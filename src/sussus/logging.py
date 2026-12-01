"""Structured logging with secret redaction.

Secrets only ever enter the process through environment variables. Their
values are collected once and scrubbed from every log event, together with
any field whose *name* looks like a credential.
"""

from __future__ import annotations

import logging
import os
import re
import sys
from collections.abc import Mapping, MutableMapping
from typing import Any

import structlog

REDACTED = "[REDACTED]"
_SECRET_NAME = re.compile(r"(key|token|secret|passw(or)?d|authorization|cookie)", re.IGNORECASE)
_MIN_SECRET_LEN = 6


def collect_secrets(environ: Mapping[str, str] | None = None) -> frozenset[str]:
    """Values of ``SUSSUS_*`` variables whose name looks like a credential."""
    env = os.environ if environ is None else environ
    return frozenset(
        value
        for name, value in env.items()
        if name.startswith("SUSSUS_")
        and _SECRET_NAME.search(name)
        and len(value) >= _MIN_SECRET_LEN
    )


def redact(value: Any, secrets: frozenset[str]) -> Any:
    if isinstance(value, str):
        for secret in secrets:
            if secret in value:
                value = value.replace(secret, REDACTED)
        return value
    if isinstance(value, Mapping):
        return {
            k: REDACTED if isinstance(k, str) and _SECRET_NAME.search(k) else redact(v, secrets)
            for k, v in value.items()
        }
    if isinstance(value, list | tuple):
        return [redact(v, secrets) for v in value]
    return value


class RedactionProcessor:
    def __init__(self, secrets: frozenset[str]) -> None:
        self._secrets = secrets

    def __call__(
        self, _logger: Any, _method: str, event_dict: MutableMapping[str, Any]
    ) -> MutableMapping[str, Any]:
        cleaned = redact(dict(event_dict), self._secrets)
        assert isinstance(cleaned, dict)
        return cleaned


def configure_logging(*, verbose: bool = False, json_output: bool = False) -> None:
    renderer: Any = (
        structlog.processors.JSONRenderer()
        if json_output
        else structlog.dev.ConsoleRenderer(colors=False)
    )
    structlog.configure(
        processors=[
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            RedactionProcessor(collect_secrets()),
            renderer,
        ],
        wrapper_class=structlog.make_filtering_bound_logger(
            logging.DEBUG if verbose else logging.INFO
        ),
        logger_factory=structlog.PrintLoggerFactory(file=sys.stderr),
        cache_logger_on_first_use=False,
    )
