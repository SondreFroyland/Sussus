"""Structured logging with secret redaction.

Secrets only ever enter the process through environment variables. Their
values are collected once, when logging is configured, and scrubbed from every
log line. On top of that every line is scrubbed of

* common token shapes: ``Bearer``/``Basic`` credentials, ``name=value`` and
  ``'name': value`` pairs whose name is a credential name (URL query strings,
  form bodies, object reprs, dict reprs, JSON text), ``user:password@`` in
  URLs, JWTs, AWS access key ids, GitHub tokens;
* the value of any field whose *name* is a credential name.

Redaction runs twice: on the structured event (which also turns exceptions,
bytes and arbitrary objects into scrubbed text) and on the finished line, so a
processor added later cannot reintroduce a secret. It never raises: a value
that cannot be processed is withheld, not printed. Every pattern is written so
that a scan is linear in the length of the text.

Limits: a secret that never was in a ``SUSSUS_*`` credential variable and has
none of the shapes above is not recognised, and a ``SUSSUS_*`` credential
shorter than six characters cannot be redacted by value (``configure_logging``
warns about it). Not recognised by shape: ``Name: value`` header lines other
than ``Authorization``, a credential name inside text that was escaped twice
(JSON inside a JSON string), and a container (``{...}``) as the value of a
credential name inside text.
"""

from __future__ import annotations

import functools
import json
import logging
import os
import re
import sys
from collections.abc import Iterable, Mapping, MutableMapping
from typing import Any

import structlog

REDACTED = "[REDACTED]"
TRUNCATED = "[TRUNCATED]"
REDACTION_FAILED = "[REDACTION FAILED: value withheld]"

# Environment variable names are matched loosely on purpose: collecting one
# value too many only hides that value, missing one prints a credential.
_SECRET_ENV_NAME = re.compile(
    r"(key|token|secret|passw(or)?d|pwd|credential|authorization|cookie)", re.IGNORECASE
)
_MIN_SECRET_LEN = 6

# Log field names are matched precisely instead: a scanner logs ``keys``,
# ``host_key_algorithms`` or ``set-cookie-flags``, and those must stay readable.
# The values of such fields are still scrubbed by value and by shape.
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_CREDENTIAL_WORDS = frozenset(
    {
        "apikey",
        "authorization",
        "cookie",
        "cookies",
        "credential",
        "credentials",
        "jwt",
        "passphrase",
        "passwd",
        "password",
        "passwords",
        "pwd",
        "secret",
        "secrets",
        "token",
    }
)
# ``key`` alone is too common (task keys, dict keys); it needs one of these in front.
_KEY_QUALIFIERS = frozenset(
    {"access", "api", "auth", "encryption", "master", "private", "secret", "session", "signing"}
)
# Words that say how a value is stored or which copy it is, not what it is:
# ``password2``, ``private_key_pem`` and ``token_value`` are still credentials.
# Trailing numbers are skipped the same way.
_VALUE_SUFFIXES = frozenset(
    {
        "again",
        "base",
        "confirm",
        "confirmation",
        "current",
        "digest",
        "enc",
        "encoded",
        "encrypted",
        "hash",
        "hex",
        "new",
        "old",
        "pem",
        "plain",
        "raw",
        "repeat",
        "str",
        "string",
        "text",
        "val",
        "value",
    }
)
_MAX_KEY_NAME_LEN = 128

# Containers nested deeper than this, or events with more values than this, are
# cut off: it bounds the work per event even for self-referencing structures.
_MAX_DEPTH = 8
_MAX_VALUES = 100_000

# Each pattern below starts with a lookbehind for the characters it consumes and
# uses possessive quantifiers. A match can then only start at the beginning of a
# run and never backtracks into it, which keeps scanning linear in the text size.

# RFC 7235 ``token68`` after the scheme. A plain word, also at the end of a
# sentence ("Basic authentication required", "offers Basic authentication."), is
# prose and left alone. No English word is longer than 20 letters, so a longer
# run of lower-case letters is taken to be a token.
_AUTH_SCHEME = re.compile(
    r"(?<![A-Za-z0-9])((?i:bearer|basic))[ \t]++"
    r"(?![A-Z]?[a-z]{1,20}+\.?+(?![A-Za-z0-9._~+/=-]))"
    r"[A-Za-z0-9._~+/-]{8,}+={0,2}+"
)
_URL_USERINFO = re.compile(r"(?<=://)[^/\s:@'\"]*+:[^/\s@'\"]++@")
# ``name=`` (query strings, form bodies, object reprs) and ``name':`` / ``name":``
# (dict reprs, JSON text).
_ASSIGNMENT_NAME = re.compile(r"(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]++)(?:=|[\"']:[ \t]*+)")
# A quoted value runs to its closing quote, escapes included, so a pass phrase
# with spaces or ``&`` is hidden whole. A quote that is never closed hides the
# rest of the line. An unquoted value ends at the first separator.
_ASSIGNMENT_VALUE = re.compile(
    r"\"((?:[^\"\\\n]|\\.)*+)"
    r"|'((?:[^'\\\n]|\\.)*+)"
    r"|([^&\s'\"\\<>;#]++)"
)
# The same for a finished JSON line. There an unescaped double quote is never
# part of a value: it ends a JSON string, and redacting across it would glue two
# fields together and leave a line that no longer parses.
_JSON_LINE_ASSIGNMENT_NAME = re.compile(r"(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]++)(?:=|':[ \t]*+)")
_JSON_LINE_ASSIGNMENT_VALUE = re.compile(r"'((?:[^'\"\\\n]|\\.)*+)|([^&\s'\"\\<>;#]++)")
_STANDALONE_TOKENS = (
    # JWT (three segments) and JWE (five).
    re.compile(
        r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}+\.[A-Za-z0-9_-]{5,}+(?:\.[A-Za-z0-9_-]*+){1,3}+"
    ),
    # AWS access key id.
    re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])"),
    # GitHub tokens, classic and fine-grained.
    re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{30,}+|github_pat_[A-Za-z0-9_]{30,}+)"),
)


def collect_secrets(environ: Mapping[str, str] | None = None) -> frozenset[str]:
    """Values of ``SUSSUS_*`` variables whose name looks like a credential."""
    env = os.environ if environ is None else environ
    return frozenset(
        value
        for name, value in env.items()
        if name.startswith("SUSSUS_")
        and _SECRET_ENV_NAME.search(name)
        and len(value) >= _MIN_SECRET_LEN
    )


def unredactable_secret_names(environ: Mapping[str, str] | None = None) -> list[str]:
    """Names of ``SUSSUS_*`` credential variables too short to be redacted by value.

    Replacing every occurrence of a very short string would mangle the log, so
    such a value is not scrubbed. The operator has to be told.
    """
    env = os.environ if environ is None else environ
    return sorted(
        name
        for name, value in env.items()
        if name.startswith("SUSSUS_")
        and _SECRET_ENV_NAME.search(name)
        and 0 < len(value) < _MIN_SECRET_LEN
    )


@functools.lru_cache(maxsize=4096)
def _is_credential_name(name: str) -> bool:
    words = [word.lower() for word in _WORD.findall(name)]
    while len(words) > 1 and (words[-1].isdigit() or words[-1] in _VALUE_SUFFIXES):
        words.pop()
    if not words:
        return False
    if words[-1] in _CREDENTIAL_WORDS or words == ["auth"]:
        return True
    return words[-1] == "key" and len(words) >= 2 and words[-2] in _KEY_QUALIFIERS


def is_credential_key(name: str) -> bool:
    """True if a field or parameter name says its value is a credential.

    The name is split into words (``apiKey``, ``X-Api-Key`` and ``API_KEY`` are
    all "api key") and must *end* in a credential term: ``password``,
    ``csrf_token`` and ``Set-Cookie`` match; ``password_field_found``,
    ``token_bucket_tokens``, ``keys`` and ``public_key_bits`` do not. Trailing
    numbers and storage words are ignored: ``password2``, ``password_hash`` and
    ``private_key_pem`` match as well.
    """
    # Longer than any real name; skipping it also keeps the cache small.
    return len(name) <= _MAX_KEY_NAME_LEN and _is_credential_name(name)


def _escaped_spellings(secret: str) -> set[str]:
    """The ways a renderer may write ``secret`` other than as it is: repr, JSON."""
    spellings: set[str] = set()
    for encode in (
        lambda s: repr(s)[1:-1],
        lambda s: s.replace("\\", "\\\\").replace("'", "\\'"),
        lambda s: json.dumps(s)[1:-1],
        lambda s: json.dumps(s, ensure_ascii=False)[1:-1],
    ):
        try:
            spellings.add(encode(secret))
        except (ValueError, TypeError):
            # The other spellings still apply.
            continue
    spellings.discard(secret)  # written as it is: covered by ``_url_spelling``
    return spellings


def _url_spelling(secret: str) -> str:
    """Pattern for ``secret`` as it is, or as any URL encoder writes it.

    Encoders disagree on what to escape: ``quote`` keeps ``/``, ``quote_plus``
    and httpx query parameters write a space as ``+``, hex digits come in
    either case. So every character that is not a letter or a digit may stand
    for itself or be percent-encoded. No quantifiers: matching stays linear.
    """
    parts: list[str] = []
    for char in secret:
        literal = re.escape(char)
        if char.isascii() and char.isalnum():
            parts.append(literal)
            continue
        encoded = "".join(f"%(?i:{byte:02X})" for byte in char.encode("utf-8", "surrogatepass"))
        plus = r"|\+" if char == " " else ""
        parts.append(f"(?:{literal}|{encoded}{plus})")
    return "".join(parts)


def _scrub_assignments(text: str, *, json_line: bool = False) -> str:
    """Mask the value in ``name=value`` / ``'name': value`` for credential names."""
    names = _JSON_LINE_ASSIGNMENT_NAME if json_line else _ASSIGNMENT_NAME
    values = _JSON_LINE_ASSIGNMENT_VALUE if json_line else _ASSIGNMENT_VALUE
    pieces: list[str] = []
    copied = 0
    for name in names.finditer(text):
        # Only the name is consumed by the search, so a pair inside the value of
        # a harmless pair ("path=/login?token=...") is still found.
        if name.start() < copied or not is_credential_key(name.group(1)):
            continue
        value = values.match(text, name.end())
        if value is None:
            continue
        group = value.lastindex or 0
        if value.start(group) == value.end(group):
            continue  # empty quoted value: nothing to hide
        pieces += (text[copied : value.start(group)], REDACTED)
        copied = value.end(group)
    if not pieces:
        return text
    pieces.append(text[copied:])
    return "".join(pieces)


def _safe_repr(value: object) -> str:
    try:
        return repr(value)
    except Exception:
        return f"<unprintable {type(value).__name__}>"


class _Budget:
    __slots__ = ("values",)

    def __init__(self) -> None:
        self.values = _MAX_VALUES


class Redactor:
    """Scrubs known secret values and token shapes from text and log values."""

    def __init__(self, secrets: frozenset[str] = frozenset()) -> None:
        alternatives: list[str] = []
        # One alternation, longest secret first: a secret that is a prefix of
        # another must not leave the tail of the longer one behind. An empty
        # secret is skipped, it would match everywhere.
        for secret in sorted(filter(None, secrets), key=lambda item: (-len(item), item)):
            # Escaped spellings first: they are the longer match where both fit
            # (a secret ending in a backslash, written as two).
            escaped = sorted(_escaped_spellings(secret), key=lambda item: (-len(item), item))
            alternatives += map(re.escape, escaped)
            alternatives.append(_url_spelling(secret))
        self._known = re.compile("|".join(alternatives)) if alternatives else None

    def _text(self, text: str, *, json_line: bool = False) -> str:
        if self._known is not None:
            text = self._known.sub(REDACTED, text)
        text = _URL_USERINFO.sub(REDACTED + "@", text)
        text = _AUTH_SCHEME.sub(r"\1 " + REDACTED, text)
        text = _scrub_assignments(text, json_line=json_line)
        for pattern in _STANDALONE_TOKENS:
            text = pattern.sub(REDACTED, text)
        return text

    def _value(self, value: Any, depth: int, budget: _Budget) -> Any:
        budget.values -= 1
        if budget.values < 0:
            return TRUNCATED
        if isinstance(value, str):
            return self._text(value)
        if value is None or isinstance(value, bool | int | float):
            return value
        if isinstance(value, bytes | bytearray | memoryview):
            return self._text(bytes(value).decode("utf-8", "backslashreplace"))
        if isinstance(value, Mapping):
            if depth >= _MAX_DEPTH:
                return TRUNCATED
            cleaned: dict[Any, Any] = {}
            for key, item in value.items():
                # Keys are scrubbed too, and reduced to what every renderer accepts.
                if isinstance(key, bytes):
                    key = key.decode("utf-8", "backslashreplace")
                if isinstance(key, str):
                    credential = is_credential_key(key)
                    key = self._text(key)
                else:
                    credential = False
                    if not (key is None or isinstance(key, bool | int | float)):
                        key = self._text(_safe_repr(key))
                cleaned[key] = REDACTED if credential else self._value(item, depth + 1, budget)
            return cleaned
        if isinstance(value, list | tuple | set | frozenset):
            if depth >= _MAX_DEPTH:
                return TRUNCATED
            return [self._value(item, depth + 1, budget) for item in value]
        # Exceptions, dataclasses, paths, ...: scrub what a renderer would print.
        return self._text(_safe_repr(value))

    def text(self, text: str, *, json_line: bool = False) -> str:
        """Scrubbed copy of ``text``. Never raises.

        ``json_line`` says that ``text`` is a rendered JSON document, which
        must still parse afterwards.
        """
        try:
            return self._text(text, json_line=json_line)
        except Exception:
            return REDACTION_FAILED

    def value(self, value: Any) -> Any:
        """Scrubbed, JSON-friendly copy of ``value``. Never raises.

        Strings are scrubbed; mappings and sequences are walked (sets and tuples
        become lists); bytes are decoded; any other object is replaced by its
        scrubbed ``repr``.
        """
        try:
            return self._value(value, 0, _Budget())
        except Exception:
            # Fail closed: an event we could not inspect is not printed.
            return REDACTION_FAILED


@functools.lru_cache(maxsize=8)
def _redactor(secrets: frozenset[str]) -> Redactor:
    return Redactor(secrets)


def redact(value: Any, secrets: frozenset[str]) -> Any:
    """Scrubbed copy of ``value``, see ``Redactor.value``."""
    return _redactor(secrets).value(value)


class RedactionProcessor:
    def __init__(self, secrets: frozenset[str]) -> None:
        self._redactor = _redactor(secrets)

    def __call__(
        self, _logger: Any, _method: str, event_dict: MutableMapping[str, Any]
    ) -> MutableMapping[str, Any]:
        cleaned = self._redactor.value(event_dict)
        if not isinstance(cleaned, dict):
            return {"event": REDACTION_FAILED}
        return cleaned


class RedactingRenderer:
    """Last processor: renders the line, then scrubs it once more.

    Whatever an earlier processor or the renderer itself turned into text
    (tracebacks, reprs) passes through the same scrubber before it is written.
    Pass ``json_lines=True`` when the renderer writes JSON, so that scrubbing
    the line cannot break it.
    """

    def __init__(self, renderer: Any, secrets: frozenset[str], *, json_lines: bool = False) -> None:
        self._renderer = renderer
        self._redactor = _redactor(secrets)
        self._json_lines = json_lines

    def __call__(self, logger: Any, method: str, event_dict: MutableMapping[str, Any]) -> str:
        line = str(self._renderer(logger, method, event_dict))
        return self._redactor.text(line, json_line=self._json_lines)


def _current_stderr_logger(*_: object) -> structlog.PrintLogger:
    # Looked up at every call: sys.stderr may be replaced after configuration
    # (test runners, redirection), and a stream captured once can be closed.
    return structlog.PrintLogger(sys.stderr)


# Secrets read at run time (SSH passwords and passphrases), added by add_secrets.
_RUNTIME_SECRETS: set[str] = set()
_SETTINGS: dict[str, bool] | None = None


def add_secrets(values: Iterable[str]) -> list[int]:
    """Redact these values from every later log line as well.

    Returns the lengths of values too short to be redacted by value (they are
    skipped, as for ``SUSSUS_*`` variables): the caller should say so.
    """
    short = [len(v) for v in values if 0 < len(v) < _MIN_SECRET_LEN]
    new = {v for v in values if len(v) >= _MIN_SECRET_LEN} - _RUNTIME_SECRETS
    if new:
        _RUNTIME_SECRETS.update(new)
        if _SETTINGS is not None:
            _configure(**_SETTINGS, warn=False)
    return short


def configure_logging(*, verbose: bool = False, json_output: bool = False) -> None:
    global _SETTINGS
    _SETTINGS = {"verbose": verbose, "json_output": json_output}
    _configure(verbose=verbose, json_output=json_output, warn=True)


def _configure(*, verbose: bool, json_output: bool, warn: bool) -> None:
    secrets = collect_secrets() | frozenset(_RUNTIME_SECRETS)
    renderer: Any = (
        structlog.processors.JSONRenderer()
        if json_output
        # The default formatter prints the local variables of every frame,
        # which is where keys and customer data live.
        else structlog.dev.ConsoleRenderer(
            colors=False, exception_formatter=structlog.dev.plain_traceback
        )
    )
    structlog.configure(
        processors=[
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            # Turn ``exc_info`` into text before redaction, so the traceback is
            # scrubbed like any other string (and is not lost in JSON output).
            structlog.processors.format_exc_info,
            RedactionProcessor(secrets),
            RedactingRenderer(renderer, secrets, json_lines=json_output),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(
            logging.DEBUG if verbose else logging.INFO
        ),
        logger_factory=_current_stderr_logger,
        cache_logger_on_first_use=False,
    )
    for name in unredactable_secret_names() if warn else ():
        structlog.get_logger("sussus.logging").warning(
            "secret_too_short_to_redact", variable=name, minimum_length=_MIN_SECRET_LEN
        )
