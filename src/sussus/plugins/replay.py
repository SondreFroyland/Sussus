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
from collections.abc import AsyncIterator, Collection, Mapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from pathlib import Path
from typing import Any, Literal

from sussus.discovery.models import Service
from sussus.net.session import MAX_READ, TlsResult
from sussus.plugins.api import HttpResponse, NoResult, Session, WebVisit, http_gap

TRANSCRIPT_FORMAT = 1


class ReplayMismatch(AssertionError):
    """The plugin did not do what it did when the transcript was recorded."""


class ReplayedError(OSError):
    """The recorded run failed here with an OSError (e.g. connection refused)."""


# As live: a check may read one of these as the peer's answer, or go on after it.
_AS_RECORDED = {
    e.__name__: e for e in (ConnectionError, ConnectionResetError, BrokenPipeError, TimeoutError)
}


def _failure(name: str) -> OSError:
    return _AS_RECORDED.get(name, ReplayedError)(name)


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def transcript(plugin_id: str, address: str, hostnames: tuple[str, ...], service: Service,
               events: list[dict[str, Any]],
               web_exclude: tuple[str, ...] = (), site: str = "",
               exclude_by_name: Mapping[str, tuple[str, ...]] | None = None,
               ) -> dict[str, Any]:  # fmt: skip
    extra: dict[str, Any] = {"web_exclude": list(web_exclude)} if web_exclude else {}
    if exclude_by_name and (web_exclude or any(exclude_by_name.values())):
        extra["exclude_by_name"] = {name: list(paths) for name, paths in exclude_by_name.items()}
    if site:
        extra["site"] = site
    return {
        "format": TRANSCRIPT_FORMAT,
        "plugin": plugin_id,
        "address": address,
        "hostnames": list(hostnames),
        "service": service.model_dump(mode="json"),
        "events": events,
        **extra,
    }


def _no_cookie_values(headers: list[list[str]]) -> list[list[str]]:
    """``headers`` with each cookie's name and attributes, and nothing for its value."""

    def without(value: str) -> str:
        pair, semicolon, attributes = value.partition(";")
        return pair.partition("=")[0] + "=" + semicolon + attributes

    return [[k, without(v) if k.lower() == "set-cookie" else v] for k, v in headers]


def _is_html(response: Mapping[str, Any]) -> bool:
    if any(k.lower() == "content-type" and "html" in v.lower() for k, v in response["headers"]):
        return True
    return base64.b64decode(response["body"])[:200].lstrip()[:1] == b"<"


def without_answers(
    events: list[dict[str, Any]], secret: Collection[str] | None
) -> list[dict[str, Any]]:
    """``events`` with the HTTP answers that can hold a password or a key taken out: those
    from the paths in ``secret`` (None: every path), and the same page from any other path.
    When the start page is one of them, that is every HTML page: a program can answer any path
    with it, and write the path or a number of its own into it (Metabase does).
    The status stays. A cookie can be such a key on any path, so no cookie keeps its value."""
    answers = [e for e in events if e["type"] == "http" and "response" in e]
    paths = {e["path"] for e in answers if secret is None or e["path"].partition("?")[0] in secret}
    pages = {e["response"]["body"] for e in answers if e["path"] in paths} - {""}
    if any(path.partition("?")[0] == "/" for path in paths):
        pages |= {e["response"]["body"] for e in answers if _is_html(e["response"])}
    out = []
    for event in events:
        response = event.get("response") if event["type"] == "http" else None
        if response is not None and (event["path"] in paths or response["body"] in pages):
            # The query too: a redirect can put a token there.
            url = response["url"].partition("?")[0]
            kept = {"url": url, "headers": [], "body": "", "blocked_redirect": None}
            event = event | {
                "left_out": True,
                "path": event["path"].partition("?")[0],
                "response": response | kept,
            }
        elif response is not None:
            headers = _no_cookie_values(response["headers"])
            event = event | {"response": response | {"headers": headers}}
        out.append(event)
    return out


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
        self._data = data
        self.plugin_id: str = data["plugin"]
        self._address: str = data["address"]
        # A recording made before checks could ask by name has the first name only.
        one = [data["hostname"]] if data.get("hostname") else []
        self._hostnames: tuple[str, ...] = tuple(data.get("hostnames") or one)
        self._service = Service.model_validate(data["service"])
        self._events: list[dict[str, Any]] = list(data["events"])
        self.web_exclude: tuple[str, ...] = tuple(data.get("web_exclude", ()))
        self.exclude_by_name: dict[str, tuple[str, ...]] = {
            name: tuple(paths) for name, paths in data.get("exclude_by_name", {}).items()
        }
        self.site: str = data.get("site", "")
        self._statuses: list[int] = []
        self._visit = WebVisit()
        self._check = ""

    def for_check(self, check: str) -> ReplayContext:
        other = ReplayContext(self._data)
        other._events, other._visit, other._check = self._events, self._visit, check
        return other

    @property
    def visit(self) -> WebVisit:
        return self._visit

    @classmethod
    def load(cls, path: Path) -> ReplayContext:
        return cls(json.loads(path.read_text(encoding="utf-8")))

    @property
    def address(self) -> str:
        return self._address

    @property
    def hostname(self) -> str | None:
        return self.site or (self._hostnames[0] if self._hostnames else None)

    @property
    def hostnames(self) -> tuple[str, ...]:
        return self._hostnames

    @property
    def service(self) -> Service:
        return self._service

    @property
    def http_gap(self) -> str:
        return http_gap(self._statuses, self._visit.own_statuses)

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
        enough: int | None = None,
        hostname: str | None = None,
    ) -> HttpResponse:
        event = self._next("http")
        asked = (method, path, dict(headers or {}), follow_redirects, hostname, self._check)
        recorded = (
            event["method"],
            event["path"],
            event["headers"],
            event["follow_redirects"],
            event.get("hostname"),
            event.get("check", ""),
        )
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
