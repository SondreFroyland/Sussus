"""The effective value of a few sshd settings, read from ``sshd_config`` text.

Rules (checked with ``sshd -T`` in the lab images, docs/data-sources.md,
"sshd_config and find"; sshd_config(5) says the same):

* keywords and the yes/no values are case-insensitive; ``Keyword value``,
  ``Keyword=value``, a quoted value and a trailing ``# comment`` all work;
* the first value of a keyword wins;
* a ``Match`` block that matches the connection overrides the global value,
  and among matching blocks the first value wins; ``Match all`` matches every
  connection;
* ``Include`` reads its files where the line stands, in that line's Match
  context; a ``Match`` inside an included file ends with that file; a relative
  path is under ``/etc/ssh``.

What this cannot know, and why the findings are ``probable``: files behind any
other ``Include`` path (named in ``unread_includes``), drop-ins the scan
account cannot read (``unreadable``), and which ``Match`` blocks apply to a
given login. The "general" value below is the one a connection gets that no
``Match`` block other than ``Match all`` selects.

Target text is untrusted: lines are capped, nothing is evaluated, and only
the checked keywords, ``Include`` and ``Match`` are kept.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

STOCK_DROPINS = "/etc/ssh/sshd_config.d/*.conf"
MAIN_FILE = "/etc/ssh/sshd_config"
# Red Hat's family includes a file from here. ``update-crypto-policies`` writes it, and it
# holds algorithms only, so it cannot decide a keyword Sussus looks at.
CRYPTO_POLICIES = "/etc/crypto-policies/"
MAX_LINES = 50_000
MAX_KEPT = 200
MAX_TEXT = 160
FILE_MARKER = "#sussus-file "
UNREADABLE_MARKER = "#sussus-unreadable "

# OpenSSH's compiled defaults, the same on Debian 12, Alpine 3.17 and Rocky 9
# (sshd -T prints "without-password", the older name of prohibit-password).
DEFAULTS: dict[str, str] = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "permitemptypasswords": "no",
}
# The spelling a report shows.
NAMES: dict[str, str] = {
    "permitrootlogin": "PermitRootLogin",
    "passwordauthentication": "PasswordAuthentication",
    "permitemptypasswords": "PermitEmptyPasswords",
}

_KEYWORD = re.compile(r"\s*([A-Za-z][A-Za-z0-9]{0,63})(?:\s*=\s*|\s+)(.*)")
_WORD = re.compile(r'"([^"]*)"?|([^\s"]+)')
_DROPIN_PATH = re.compile(r"/etc/ssh/sshd_config\.d/[^\x00-\x1f/]{1,200}")


def _clean(value: str, limit: int = MAX_TEXT) -> str:
    return "".join(c for c in value[:limit] if c.isprintable())


def _arguments(text: str) -> list[str]:
    """sshd's argument split: whitespace, double quotes, and a ``#`` word ends the line."""
    words: list[str] = []
    for found in _WORD.finditer(text):
        bare = found.group(2)
        if bare is not None and bare.startswith("#"):
            break
        words.append(found.group(1) if bare is None else bare)
        if len(words) >= 64:
            break
    return words


@dataclass(frozen=True, slots=True)
class Setting:
    keyword: str  # lower case
    value: str  # the first argument, lower case
    file: str
    line: int
    match: str  # "" (global), "all", or the Match criteria as written (capped)

    @property
    def where(self) -> str:
        return f"{self.file} line {self.line}"

    def record(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "file": self.file,
            "line": self.line,
            "match": self.match,
        }


@dataclass(slots=True)
class DropIns:
    """The ``sshd-config-d`` command's output, split into its files."""

    files: list[tuple[str, str]] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)


def parse_dropins(text: str) -> DropIns:
    found = DropIns()
    current: list[str] | None = None
    path = ""
    for line in text.split("\n")[:MAX_LINES]:
        if line.startswith(FILE_MARKER) or line.startswith(UNREADABLE_MARKER):
            if current is not None:
                found.files.append((path, "\n".join(current)))
                current = None
            marked = line.split(" ", 1)[1].strip()
            if line.startswith(UNREADABLE_MARKER):
                if marked == "/etc/ssh/sshd_config.d" or _DROPIN_PATH.fullmatch(marked):
                    found.unreadable.append(_clean(marked))
            elif _DROPIN_PATH.fullmatch(marked):
                path, current = _clean(marked), []
            continue
        if current is not None:
            current.append(line)
    if current is not None:
        found.files.append((path, "\n".join(current)))
    return found


def includes_stock_dropins(main: str) -> bool:
    """Whether the main file names the stock drop-in directory (any context)."""
    for raw in main.split("\n")[:MAX_LINES]:
        found = _KEYWORD.fullmatch(raw)
        if found is None or found.group(1).lower() != "include":
            continue
        if any(_resolve(p) == STOCK_DROPINS for p in _arguments(found.group(2))):
            return True
    return False


def _resolve(path: str) -> str:
    return path if path.startswith("/") else "/etc/ssh/" + path


@dataclass(slots=True)
class SshdConfig:
    settings: list[Setting] = field(default_factory=list)
    unread_includes: list[str] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)
    # keyword -> the first file that was not read before the keyword's first value
    # outside a specific Match block, so that a value in it would win.
    unread_before: dict[str, str] = field(default_factory=dict)

    def general(self, keyword: str) -> Setting | None:
        """The setting that decides ``keyword`` for a connection no specific
        ``Match`` block selects; None means OpenSSH's default."""
        for wanted in ("all", ""):
            for setting in self.settings:
                if setting.keyword == keyword and setting.match == wanted:
                    return setting
        return None

    def value(self, keyword: str) -> str:
        setting = self.general(keyword)
        return DEFAULTS[keyword] if setting is None else setting.value

    def narrowed(self, keyword: str) -> list[Setting]:
        """Settings of ``keyword`` inside a specific Match block."""
        return [s for s in self.settings if s.keyword == keyword and s.match not in ("", "all")]

    def record(self) -> dict[str, Any]:
        values: dict[str, Any] = {}
        for keyword in DEFAULTS:
            setting = self.general(keyword)
            values[keyword] = (
                {"value": DEFAULTS[keyword], "file": "", "line": 0, "match": "", "default": True}
                if setting is None
                else setting.record() | {"default": False}
            ) | {"unread_before": self.unread_before.get(keyword, "")}
        return {
            "values": values,
            "narrowed": {
                k: [s.record() for s in self.narrowed(k)[:20]] for k in DEFAULTS if self.narrowed(k)
            },
            "unread_includes": self.unread_includes[:MAX_KEPT],
            "unreadable": self.unreadable[:MAX_KEPT],
        }


class _Reader:
    def __init__(self, dropins: DropIns | None) -> None:
        self.config = SshdConfig()
        self._dropins = dropins
        self._lines = 0
        self._expanding = False
        self._decided: set[str] = set()  # keywords with a value outside a specific Match
        if dropins is not None:
            self.config.unreadable = list(dropins.unreadable)

    def read(self, name: str, text: str, match: str) -> None:
        """One file, starting in ``match`` context; its own Match ends with it."""
        for number, line in enumerate(text.split("\n"), start=1):
            raw = line.rstrip("\r")
            self._lines += 1
            if self._lines > MAX_LINES:
                return
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            found = _KEYWORD.fullmatch(raw)
            if found is None:
                continue
            keyword = found.group(1).lower()
            words = _arguments(found.group(2))
            if keyword == "match":
                criteria = " ".join(words)
                match = "all" if criteria.lower() == "all" else _clean(criteria) or "?"
            elif keyword == "include":
                for path in words:
                    self._include(_resolve(path), match)
            elif keyword in DEFAULTS and words and len(self.config.settings) < MAX_LINES:
                self.config.settings.append(
                    Setting(keyword, words[0].lower()[:64], name, number, match)
                )
                if match in ("", "all"):
                    self._decided.add(keyword)

    def _not_read(self, path: str, match: str) -> None:
        """``path`` stands here in the configuration and was not read."""
        if path.startswith(CRYPTO_POLICIES) and ".." not in path.split("/"):
            return
        if match in ("", "all"):
            for keyword in DEFAULTS.keys() - self._decided:
                self.config.unread_before.setdefault(keyword, _clean(path))

    def _include(self, path: str, match: str) -> None:
        if path == STOCK_DROPINS and self._dropins is not None and not self._expanding:
            self._expanding = True
            # sshd reads the files in the order of their names. The directory itself is
            # listed when it could not be read, and sorts first.
            unread = sorted(self._dropins.unreadable)
            try:
                for name, text in self._dropins.files:
                    while unread and unread[0] < name:
                        self._not_read(unread.pop(0), match)
                    self.read(name, text, match)
                for left in unread:
                    self._not_read(left, match)
            finally:
                self._expanding = False
            return
        self._not_read(path, match)
        if len(self.config.unread_includes) < MAX_KEPT:
            self.config.unread_includes.append(_clean(path))


def evaluate(main: str, dropins: DropIns | None) -> SshdConfig:
    """The main file with the stock drop-ins read where it includes them.
    ``dropins`` None: they were not read (an ``Include`` of them is unread)."""
    reader = _Reader(dropins)
    reader.read(MAIN_FILE, main, "")
    return reader.config
