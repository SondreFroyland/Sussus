"""Replay a recorded plugin run, so every plugin is tested offline against real answers.

A transcript is recorded during a real scan (``sussus scan --record-dir``).
On replay the plugin must make exactly the same requests in the same order
and send exactly the same bytes; anything else is a :class:`ReplayMismatch`.
That also pins what a check sends: a changed payload fails its test until a
new transcript is recorded and reviewed.
"""

from __future__ import annotations

import base64
import json
from collections.abc import AsyncIterator, Mapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from pathlib import Path
from typing import Any, Literal

from sussus.discovery.models import Service
from sussus.net.session import MAX_READ, TlsResult
from sussus.plugins.api import HttpResponse, NoResult, Session, http_gap

TRANSCRIPT_FORMAT = 1


class ReplayMismatch(AssertionError):
    """The plugin did not do what it did when the transcript was recorded."""


class ReplayedError(OSError):
    """The recorded run failed here with an OSError (e.g. connection refused)."""


# As live: a check may read one of these as the peer's answer.
_AS_RECORDED = {e.__name__: e for e in (ConnectionResetError, BrokenPipeError, TimeoutError)}


def _failure(name: str) -> OSError:
    return _AS_RECORDED.get(name, ReplayedError)(name)


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def transcript(plugin_id: str, address: str, hostname: str | None, service: Service,
               events: list[dict[str, Any]],
               web_exclude: tuple[str, ...] = (),
               site: str = "") -> dict[str, Any]:  # fmt: skip
    extra: dict[str, Any] = {"web_exclude": list(web_exclude)} if web_exclude else {}
    if site:
        extra["site"] = site
    return {
        "format": TRANSCRIPT_FORMAT,
        "plugin": plugin_id,
        "address": address,
        "hostname": hostname,
        "service": service.model_dump(mode="json"),
        "events": events,
        **extra,
    }


class _ReplaySession:
    def __init__(self, steps: list[dict[str, Any]]) -> None:
        self._steps = list(steps)
        self.timed_out = False

    def _next(self, op: str, **expected: object) -> dict[str, Any]:
        if not self._steps:
            raise ReplayMismatch(f"plugin did {op} after the recorded session ended")
        step = self._steps.pop(0)
        if step["op"] != op or any(step.get(k) != v for k, v in expected.items()):
            raise ReplayMismatch(f"plugin did {op} {expected}, recording has {step}")
        self.timed_out = False
        if "error" in step:
            raise _failure(step["error"])
        return step

    def _read(self, op: str, **expected: object) -> bytes:
        step = self._next(op, **expected)
        self.timed_out = step.get("timed_out", False)
        return _unb64(step["data"])

    async def send(self, data: bytes) -> None:
        self._next("send", data=base64.b64encode(data).decode("ascii"))

    @staticmethod
    def _size(wanted: int) -> None:
        """The live session's rule (``TcpSession._budget``), so a replay fails where it would."""
        if not 1 <= wanted <= MAX_READ:
            raise ValueError(f"read size must be between 1 and {MAX_READ}")

    async def read(self, max_bytes: int = 4096, *, wait: float | None = None) -> bytes:
        self._size(max_bytes)
        return self._read("read", max=max_bytes)

    async def read_exactly(self, count: int, *, wait: float | None = None) -> bytes:
        self._size(count)
        return self._read("read_exactly", max=count)

    async def read_until(
        self, marker: bytes, max_bytes: int = 65536, *, wait: float | None = None
    ) -> bytes:
        self._size(max_bytes)
        return self._read("read_until", marker=base64.b64encode(marker).decode(), max=max_bytes)

    def finish(self) -> None:
        if self._steps:
            raise ReplayMismatch(f"plugin stopped early; recording continues with {self._steps[0]}")


class ReplayContext:
    def __init__(self, data: Mapping[str, Any]) -> None:
        if data.get("format") != TRANSCRIPT_FORMAT:
            raise ValueError("unsupported transcript format")
        self.plugin_id: str = data["plugin"]
        self._address: str = data["address"]
        self._hostname: str | None = data.get("hostname")
        self._service = Service.model_validate(data["service"])
        self._events: list[dict[str, Any]] = list(data["events"])
        self.web_exclude: tuple[str, ...] = tuple(data.get("web_exclude", ()))
        self.site: str = data.get("site", "")
        self._statuses: list[int] = []

    @classmethod
    def load(cls, path: Path) -> ReplayContext:
        return cls(json.loads(path.read_text(encoding="utf-8")))

    @property
    def address(self) -> str:
        return self._address

    @property
    def hostname(self) -> str | None:
        return self._hostname

    @property
    def service(self) -> Service:
        return self._service

    @property
    def http_gap(self) -> str:
        return http_gap(self._statuses)

    def _next(self, kind: str) -> dict[str, Any]:
        if not self._events:
            raise ReplayMismatch(f"plugin made a {kind} call that was not recorded")
        event = self._events.pop(0)
        if event["type"] != kind:
            raise ReplayMismatch(f"plugin made a {kind} call, recording has {event['type']}")
        return event

    def finish(self) -> None:
        """Call after the plugin returns: every recorded call must have been made."""
        if self._events:
            raise ReplayMismatch(f"plugin skipped recorded calls: {self._events[0]['type']}")

    @asynccontextmanager
    async def _session(self) -> AsyncIterator[Session]:
        event = self._next("tcp")
        if "error" in event:
            raise _failure(event["error"])
        session = _ReplaySession(event["steps"])
        try:
            yield session
        except NoResult:
            session.finish()  # a check that gives up must also have done all it did live
            raise
        session.finish()

    def tcp(self) -> AbstractAsyncContextManager[Session]:
        return self._session()

    async def http(
        self,
        method: Literal["GET", "HEAD", "OPTIONS"],
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        follow_redirects: bool = False,
        max_body: int = 65536,
    ) -> HttpResponse:
        event = self._next("http")
        asked = (method, path, dict(headers or {}), follow_redirects)
        recorded = (event["method"], event["path"], event["headers"], event["follow_redirects"])
        if asked != recorded:
            raise ReplayMismatch(f"plugin requested {asked}, recording has {recorded}")
        if "error" in event:
            raise _failure(event["error"])
        r = event["response"]
        self._statuses.append(r["status"])
        return HttpResponse(
            r["url"],
            r["status"],
            tuple((k, v) for k, v in r["headers"]),
            _unb64(r["body"]),
            r["truncated"],
            r["blocked_redirect"],
        )

    async def tls(self) -> TlsResult:
        event = self._next("tls")
        if "error" in event:
            raise _failure(event["error"])
        r = event["result"]
        der = _unb64(r["cert_der"]) if r["cert_der"] else None
        return TlsResult(r["version"], r["cipher"], r["bits"], der)

    async def nse(self, scripts: tuple[str, ...]) -> dict[str, str]:
        event = self._next("nse")
        if event["scripts"] != list(scripts):
            raise ReplayMismatch(f"plugin ran scripts {scripts}, recording has {event['scripts']}")
        return dict(event["result"])
