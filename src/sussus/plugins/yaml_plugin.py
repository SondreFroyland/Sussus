"""Simple checks written as data: one fixed request, a few matchers, one observation.

A YAML plugin cannot do anything a reviewer cannot read at a glance: it sends
a fixed request (an HTTP read on a fixed list of paths, or a fixed TCP
payload), compares the answer with literal matchers, and reports. Regular
expressions are length-limited and refused when they could backtrack
catastrophically, because Python's ``re`` has no timeout.
"""

from __future__ import annotations

import re
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from sussus.findings.models import Confidence
from sussus.plugins.api import (
    HttpResponse,
    NoResult,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    fingerprint,
    landing,
    redact_pairs,
)
from sussus.plugins.context import check_path
from sussus.web.urls import masked_location

MAX_PATHS = 25
MAX_EXCERPT = 1500
# A quantifier applied to a group that holds a quantifier or an alternation:
# (a+)+ and (a|aa)* backtrack exponentially. Refusing every such group is
# stricter than needed, which is fine for the simple patterns checks use.
_NESTED_QUANTIFIER = re.compile(r"\((?:[^()\\]|\\.)*[*+?}|](?:[^()\\]|\\.)*\)\s*[*+?{]")
Header = Annotated[str, StringConstraints(pattern=r"^[a-z0-9-]{1,60}$")]


def safe_regex(pattern: str) -> re.Pattern[str]:
    if len(pattern) > 200:
        raise ValueError("regex longer than 200 characters")
    if _NESTED_QUANTIFIER.search(pattern) or "(?=" in pattern or "(?!" in pattern:
        raise ValueError(f"regex {pattern!r} could backtrack catastrophically")
    return re.compile(pattern)


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class HttpProbe(_Model):
    method: Literal["GET", "HEAD"] = "GET"
    paths: tuple[str, ...] = Field(default=("/",), min_length=1, max_length=MAX_PATHS)
    # GET only: also judge the page of the same service that a path redirects to
    # (``plugins.api.landing``); {path} and {request} in the summary name where it was.
    follow_same_origin: bool = False

    @field_validator("paths")
    @classmethod
    def _paths(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(check_path(p) for p in value)

    @model_validator(mode="after")
    def _follows_get(self) -> HttpProbe:
        if self.follow_same_origin and self.method != "GET":
            raise ValueError("follow_same_origin needs method GET")
        return self


class TcpProbe(_Model):
    send: str = ""  # sent as-is (UTF-8); empty means read the banner only
    read: int = Field(default=4096, ge=1, le=65536)


class Probe(_Model):
    http: HttpProbe | None = None
    tcp: TcpProbe | None = None


class Match(_Model):
    """All given conditions must hold."""

    status: tuple[int, ...] = ()
    missing_headers: tuple[Header, ...] = ()  # holds when at least one is missing
    present_headers: tuple[Header, ...] = ()
    header_contains: dict[Header, str] = Field(default_factory=dict)
    body_contains: tuple[str, ...] = ()  # all, case-sensitive
    body_not_contains: tuple[str, ...] = ()
    regex: str = ""  # on the body (HTTP) or the received data (TCP)

    @field_validator("regex")
    @classmethod
    def _regex(cls, value: str) -> str:
        if value:
            safe_regex(value)
        return value


class Report(_Model):
    summary: str  # may use {path}, {status}, {missing}, {request}
    excerpt: Literal["none", "headers", "body", "redacted"] = "headers"
    confidence: Confidence = Confidence.CONFIRMED


class YamlSpec(_Model):
    meta: PluginMeta
    probe: Probe
    match: Match
    report: Report

    @field_validator("probe")
    @classmethod
    def _one_probe(cls, value: Probe) -> Probe:
        if (value.http is None) == (value.tcp is None):
            raise ValueError("probe needs exactly one of http or tcp")
        return value


def _shown_header(name: str, value: str) -> str:
    """A header of the answer as evidence. The server hands out session ids in two of them:
    a cookie's value is masked, and a redirect ends before its query and path parameters."""
    if name.lower() == "set-cookie":
        pair, sep, attributes = value.partition(";")
        cookie, equals, secret = pair.partition("=")
        if not equals:
            cookie, secret = "", pair
        value = f"{cookie}{equals}<{len(secret.strip())} chars masked>{sep}{attributes}"
    elif name.lower() in ("location", "content-location", "refresh"):
        value = masked_location(value).split(";", 1)[0]
    return f"{name}: {value}"


def _excerpt(kind: str, headers: str, body: bytes) -> tuple[str, bool]:
    if kind == "none":
        return "", False
    if kind == "headers":
        return headers[:MAX_EXCERPT], False
    text = body.decode("utf-8", "replace")
    if kind == "redacted":
        return f"{redact_pairs(text)}\n(sha256 {fingerprint(body)}, {len(body)} bytes)", True
    return text[:MAX_EXCERPT], False


class YamlPlugin(Plugin):
    def __init__(self, spec: YamlSpec) -> None:
        self.meta = spec.meta
        self._spec = spec
        self._regex = safe_regex(spec.match.regex) if spec.match.regex else None

    def _body_matches(self, text: str) -> bool:
        m = self._spec.match
        return (
            all(s in text for s in m.body_contains)
            and not any(s in text for s in m.body_not_contains)
            and (self._regex is None or self._regex.search(text) is not None)
        )

    def _http_match(self, response: HttpResponse) -> list[str] | None:
        """The missing headers (possibly empty) when the response matches, else None."""
        m = self._spec.match
        if m.status and response.status not in m.status:
            return None
        if any(response.header(h) is None for h in m.present_headers):
            return None
        for name, needle in m.header_contains.items():
            if needle.lower() not in (response.header(name) or "").lower():
                return None
        missing = [h for h in m.missing_headers if response.header(h) is None]
        if m.missing_headers and not missing:
            return None
        return missing if self._body_matches(response.text) else None

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        probe, report = self._spec.probe, self._spec.report
        found: list[Observation] = []
        if probe.http is not None:
            for path in probe.http.paths:
                gap = ""
                try:
                    if probe.http.follow_same_origin:
                        answers, gap = await landing(ctx, path)
                    else:
                        answers = [(path, await ctx.http(probe.http.method, path))]
                except OSError as exc:
                    if not found:
                        raise
                    detail = f"no answer to {probe.http.method} {path} ({type(exc).__name__})"
                    raise NoResult(detail, found) from exc
                matches = [(p, r, self._http_match(r)) for p, r in answers]
                hit = next(((p, r, m) for p, r, m in matches if m is not None), None)
                if hit is None:
                    if gap:
                        raise NoResult(gap, found)
                    continue
                where, response, missing = hit
                asked = [p for p, _ in answers]
                request = " ; ".join(
                    f"{probe.http.method} {p}" for p in asked[: asked.index(where) + 1]
                )
                row = self._spec.match
                about = {n.lower() for n in (*row.missing_headers, *row.present_headers)}
                about |= {n.lower() for n in row.header_contains}
                # Of the others only the name: a cookie opens the program it belongs to.
                header_text = f"HTTP {response.status}\n" + "\n".join(
                    _shown_header(k, v) if k.lower() in about else k for k, v in response.headers
                )
                excerpt, redacted = _excerpt(report.excerpt, header_text, response.body)
                found.append(
                    Observation(
                        summary=report.summary.format(
                            path=where,
                            status=response.status,
                            missing=", ".join(missing),
                            request=request,
                        ),
                        excerpt=excerpt,
                        request=request,
                        confidence=report.confidence,
                        discriminator=path if len(probe.http.paths) > 1 else "",
                        redacted=redacted,
                    )
                )
        elif probe.tcp is not None:
            async with ctx.tcp() as session:
                if probe.tcp.send:
                    await session.send(probe.tcp.send.encode())
                data = await session.read_exactly(probe.tcp.read, wait=3.0)
            if not data:
                return self.no_answer(ctx.service, "the server sent nothing")
            if self._body_matches(data.decode("utf-8", "replace")):
                request = repr(probe.tcp.send) if probe.tcp.send else "(banner only)"
                excerpt, redacted = _excerpt(
                    "body" if report.excerpt == "headers" else report.excerpt, "", data
                )
                found.append(
                    Observation(
                        summary=report.summary.format(
                            path="", status="", missing="", request=request
                        ),
                        excerpt=excerpt,
                        request=request,
                        confidence=report.confidence,
                        redacted=redacted,
                    )
                )
        return found
