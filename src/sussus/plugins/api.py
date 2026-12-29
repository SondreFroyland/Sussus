"""Everything a check plugin may use. Python plugins import only from here.

A plugin is told about one service (``ProbeContext.service``) and talks to it
through the context: a bounded TCP session, read-only HTTP requests, or a TLS
handshake. The context enforces scope, rate limits and the audit log; a
plugin never sees a socket. It returns :class:`Observation` objects, and the
engine turns them into findings using the plugin's metadata.

Rules for plugin authors (see docs/plugins.md): detection only, fixed
payloads, no credential guessing, no wordlists, evidence redacted when it is
itself sensitive.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping, Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal, Protocol
from urllib.parse import urljoin, urlsplit

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from sussus.discovery.models import Service
from sussus.discovery.nmap_xml import MAX_SCRIPT_OUTPUT
from sussus.findings.models import Confidence, Severity
from sussus.net.session import TlsResult
from sussus.plugins.cvss import base_score
from sussus.recognition.pages import icon_path, redirect_path, redirect_target
from sussus.recognition.products import MAX_VERSION_PATHS, Recognised, recognise
from sussus.recognition.version import read as read_version
from sussus.web.urls import debug_endpoint, denied_name, normalize, request_refusal

__all__ = [
    "MAX_SCRIPT_OUTPUT",
    "MAX_VERSION_PATHS",
    "NOT_SERVED",
    "AppliesTo",
    "Component",
    "Confidence",
    "HttpResponse",
    "LocalizedText",
    "NoResult",
    "NotRun",
    "NothingFound",
    "Observation",
    "Plugin",
    "PluginMeta",
    "ProbeContext",
    "ProgramAt",
    "Recognised",
    "Service",
    "Session",
    "Severity",
    "SiteSeen",
    "TlsResult",
    "WebVisit",
    "answers_in_tls",
    "band",
    "debug_endpoint",
    "denied_name",
    "excluded_gap",
    "fingerprint",
    "http_gap",
    "icon_path",
    "landing",
    "own_path",
    "path_refusal",
    "plain_path",
    "read_version",
    "recognise",
    "redact_pairs",
    "redirect_path",
    "redirect_target",
    "request_refusal",
    "shown_path",
]

Category = Literal["tls", "ssh", "web", "service", "smb", "rdp", "dns", "other"]
CweId = Annotated[str, StringConstraints(pattern=r"^CWE-[0-9]{1,5}$")]
CveId = Annotated[str, StringConstraints(pattern=r"^CVE-[0-9]{4}-[0-9]{4,7}$")]
Url = Annotated[str, StringConstraints(pattern=r"^https?://[^\s]{1,300}$")]


def band(score: float) -> Severity:
    """The CVSS qualitative rating of a base score."""
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0:
        return Severity.LOW
    return Severity.INFO


class AppliesTo(BaseModel):
    """Which services a plugin runs against: a matching name OR a matching port.

    ``tls`` narrows it further when set. An empty selector applies to nothing,
    so a plugin can never run against every port by accident.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    services: tuple[Annotated[str, StringConstraints(pattern=r"^[a-z0-9.+/-]{1,40}$")], ...] = ()
    ports: tuple[Annotated[int, Field(ge=1, le=65535)], ...] = ()
    tls: bool | None = None

    def matches(self, service: Service) -> bool:
        if service.proto != "tcp" or service.state != "open":
            return False
        if self.tls is not None and service.tls != self.tls:
            return False
        return service.name in self.services or service.port in self.ports


class LocalizedText(BaseModel):
    """A plugin's report text in one other language."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: Annotated[str, StringConstraints(min_length=3, max_length=120)]
    description: Annotated[str, StringConstraints(min_length=10, max_length=2000)]
    remediation: Annotated[str, StringConstraints(min_length=10, max_length=2000)]


class PluginMeta(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{2,63}$")]
    name: Annotated[str, StringConstraints(min_length=3, max_length=120)]
    category: Category
    severity: Severity
    # A CVSS 3.1 base vector; the score is computed from it. Empty for
    # observations that have no meaningful vector (severity "info").
    cvss_v31: str = ""
    cve: tuple[CveId, ...] = ()
    cwe: tuple[CweId, ...] = ()
    description: Annotated[str, StringConstraints(min_length=10, max_length=2000)]
    remediation: Annotated[str, StringConstraints(min_length=10, max_length=2000)]
    references: tuple[Url, ...] = ()
    applies_to: AppliesTo = AppliesTo()
    # Set for a check of one web program (``plugins/programs.py``): it runs where
    # ``web-product`` recognised the program of this name, whatever the port.
    program: Annotated[str, StringConstraints(max_length=80)] = ""
    requires: tuple[Literal["nmap"], ...] = ()
    # The check is about the host, not one port (e.g. SMB over 139 and 445):
    # the engine runs it on the first applicable service that gives an answer, and
    # that answer stands for the host's other applicable ports, before and after.
    per_host: bool = False
    # Report text in other languages, keyed by language ("nb"). English (the
    # fields above) is the fallback for anything not given.
    translations: Mapping[Literal["nb"], LocalizedText] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _consistent(self) -> PluginMeta:
        if self.severity is Severity.UNRATED:
            raise ValueError("a plugin knows what it found: severity 'unrated' is not allowed")
        if self.cvss_v31:
            expected = band(base_score(self.cvss_v31))
            if expected is not self.severity:
                raise ValueError(
                    f"severity {self.severity.value!r} does not match the CVSS vector, "
                    f"which rates {expected.value!r}"
                )
        elif self.severity is not Severity.INFO:
            raise ValueError("cvss_v31 is required for every severity except 'info'")
        if bool(self.applies_to.services or self.applies_to.ports) == bool(self.program):
            raise ValueError("applies_to must name at least one service or port, or program one")
        return self

    @property
    def score(self) -> float | None:
        return base_score(self.cvss_v31) if self.cvss_v31 else None


@dataclass(frozen=True, slots=True)
class Component:
    """A software component a check identified, to be matched against the local
    vulnerability database (e.g. a JavaScript library a page loads)."""

    # "npm": name is the package ("jquery"). "cpe": name is the CPE "vendor:product"
    # as NVD spells it ("wordpress:wordpress"), for server-side software.
    # "windows": version is the Windows version "major.minor.build" ("6.1.7601");
    # matched by release (matching/windows.py), not by CPE.
    ecosystem: Literal["npm", "cpe", "windows"]
    name: str
    version: str  # "": the product was recognised, its version was not read
    seen_at: str  # where it was found, e.g. "/js/jquery.min.js"
    # The CPE sw_edition when the check knows it ("community", "enterprise"); ""
    # when unknown. NVD lists some versions as affected for one edition only.
    edition: str = ""
    # How the report names the product ("Apache CouchDB"); "" uses the CPE product.
    display_name: str = ""

    @property
    def key(self) -> str:
        """The product in the store and on its findings: "grafana:grafana", "npm:jquery"."""
        return self.name if self.ecosystem == "cpe" else f"{self.ecosystem}:{self.name}"


@dataclass(frozen=True, slots=True)
class Observation:
    """One thing a plugin saw. The engine adds severity, CVSS and text from the metadata."""

    summary: str  # one or two sentences: what was observed, in plain words
    excerpt: str = ""  # the relevant part of what the service sent (redacted when sensitive)
    request: str = ""  # what was sent, e.g. "GET /.git/config"
    confidence: Confidence = Confidence.CONFIRMED
    discriminator: str = ""  # keeps several observations of one plugin apart, e.g. the path
    title: str = ""  # overrides the plugin name when set
    redacted: bool = False
    component: Component | None = None  # also matched against known vulnerabilities
    parts: tuple[Component, ...] = ()  # parts of it with their own versions, matched too
    # A CVSS 3.1 vector for this case when it differs from the plugin's
    # (an open Tomcat Manager is worse than a status page); severity follows it.
    cvss_v31: str = ""


def _printable(detail: str) -> str:
    """A reason may quote the server, and it ends up in the terminal and the report."""
    return "".join(c if c.isprintable() else "?" for c in detail[:200])


class NoResult(Exception):
    """Raised by a plugin that reached the service but cannot say whether the weakness
    is there: the tool it relies on printed nothing it can read, or the service
    refused a step the check needs. The engine records the check as ``no_result``
    with ``detail``, so the report lists it as a coverage gap instead of "not found",
    and a per-host check is tried again on the host's next applicable port. If it
    answers there, that answer stands for the host and the gap is gone.

    ``observations`` are what the check did find before it had to stop. They become
    findings; the check stays a gap for what it did not get to.
    """

    def __init__(self, detail: str, observations: Sequence[Observation] = ()) -> None:
        super().__init__(detail)
        self.detail = _printable(detail)
        self.observations = tuple(observations)


class NotRun(Exception):
    """Raised by a plugin that has nothing to ask the service with: something it needs is
    missing on Sussus's side, such as a name for the host in scope. Raised before anything
    is sent. The engine records the check as ``not_run`` with ``detail``.

    As with :class:`NoResult`, the report lists it as a coverage gap and ``sussus diff``
    does not close a finding on it. The host's assessment does not count it, because the
    service did not fail to answer.
    """

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = _printable(detail)


class NothingFound(Exception):
    """Raised by a plugin that got its answer and found nothing, when the answer is worth
    less than usual: ``detail`` says what it leaves open. The engine records the check as
    ``ran`` with ``detail``, so this is no coverage gap.

    It is for the code that reads check runs afterwards: ``sussus diff`` does not close a
    finding the newer run did not look for, and the Windows guesses are not dropped on an
    answer from another web server. A plugin with nothing to add returns ``[]``.
    """

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = _printable(detail)


@dataclass(frozen=True, slots=True)
class HttpResponse:
    url: str
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    truncated: bool = False
    blocked_redirect: str | None = None  # where an out-of-scope redirect pointed
    # Set by ``WebVisit.ask``, which leaves the middle of a long answer out (``truncated``):
    # False when the answer went on after what was read.
    end_read: bool = True

    def header(self, name: str) -> str | None:
        wanted = name.lower()
        return next((v for k, v in self.headers if k.lower() == wanted), None)

    def header_values(self, name: str) -> list[str]:
        wanted = name.lower()
        return [v for k, v in self.headers if k.lower() == wanted]

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


@dataclass(frozen=True, slots=True)
class ProgramAt:
    """A program ``web-product`` recognised at one site."""

    name: str
    version: str = ""  # "": not read
    product: str = ""  # as in ``Component.key``; "" when it has no CPE name


@dataclass(slots=True)
class SiteSeen:
    """What ``web-product`` saw of a web service under one name (None: by address)."""

    name: str | None
    # "/" and what its redirects led to, as (path, answer). The last one is the start page.
    pages: list[tuple[str, HttpResponse]] = field(default_factory=list)
    # What else was asked for, by path ("HEAD /path" for a HEAD); None: it got no answer.
    answers: dict[str, HttpResponse | None] = field(default_factory=dict)
    icons: tuple[bytes, ...] = ()
    programs: tuple[ProgramAt, ...] = ()
    # Whether it was looked at to the end: ``programs`` then names all there are.
    known: bool = False
    # The first site that showed the same start page, and the same programs. What a program
    # makes anew for each visitor (tokens), and the name asked, do not make it another page.
    same_as: SiteSeen | None = None


MAX_VISIT_BODY = 1024 * 1024
# Kept of a longer answer. Superset 3 and 4 write a whole language file into their page, and
# what tells who the visitor is comes after it.
VISIT_BODY_START = 128 * 1024
VISIT_BODY_END = 32 * 1024
# After these, nothing more is asked of the service. Three failures in a row are one trip
# of the host's circuit breaker; the plugin timeout is 60 seconds.
MAX_VISIT_FAILURES = 2
MAX_VISIT_REQUESTS = 60
MAX_VISIT_TIME = timedelta(seconds=30)


@dataclass(slots=True)
class WebVisit:
    """What ``web-product``, and the checks of the programs it recognised, have asked of
    one service over all its names, and what they saw."""

    requests: int = 0
    failures: int = 0  # in a row
    started: datetime = field(default_factory=lambda: datetime.now(UTC))
    sites: list[SiteSeen] = field(default_factory=list)
    # Statuses of NOT_SERVED that came with a program's version: its own, not a proxy's. A
    # sealed Vault answers with a 503.
    own_statuses: list[int] = field(default_factory=list)

    async def ask(
        self, ctx: ProbeContext, path: str, name: str | None, method: Literal["GET", "HEAD"] = "GET"
    ) -> HttpResponse:
        self.requests += 1
        self.failures += 1
        answer = await ctx.http(
            method, path, max_body=MAX_VISIT_BODY, enough=VISIT_BODY_START, hostname=name
        )
        self.failures = 0
        body = answer.body
        answer = replace(answer, end_read=not answer.truncated)
        if len(body) > VISIT_BODY_START + VISIT_BODY_END:
            body = body[:VISIT_BODY_START] + body[-VISIT_BODY_END:]
            answer = replace(answer, body=body, truncated=True)
        return answer

    def enough(self) -> str:
        """Why nothing more is asked for; "" while there is no reason."""
        if self.failures >= MAX_VISIT_FAILURES:
            return "the service stopped answering"
        if self.requests >= MAX_VISIT_REQUESTS:
            return f"{self.requests} requests sent"
        if datetime.now(UTC) - self.started >= MAX_VISIT_TIME:
            return f"{MAX_VISIT_TIME.seconds} seconds spent"
        return ""


class Session(Protocol):
    @property
    def timed_out(self) -> bool:
        """Whether the last read stopped because its time ran out. False when it got what
        it asked for or the peer closed the connection. A peer that resets the connection
        before it sent anything makes the read raise ``ConnectionResetError`` instead."""
        ...

    async def send(self, data: bytes) -> None: ...

    async def read(self, max_bytes: int = 4096, *, wait: float | None = None) -> bytes: ...

    async def read_exactly(self, count: int, *, wait: float | None = None) -> bytes: ...

    async def read_until(
        self, marker: bytes, max_bytes: int = 65536, *, wait: float | None = None
    ) -> bytes: ...


class ProbeContext(Protocol):
    @property
    def address(self) -> str: ...

    @property
    def hostname(self) -> str | None: ...

    @property
    def site(self) -> str:
        """The name of the host that :meth:`http` asks by; empty: its address."""
        ...

    @property
    def hostnames(self) -> tuple[str, ...]:
        """Every name of this host that is listed in scope; ``hostname`` is the first."""
        ...

    @property
    def service(self) -> Service: ...

    @property
    def visit(self) -> WebVisit:
        """Filled in by ``web-product``, for the checks of the programs it recognises."""
        ...

    def for_check(self, check: str) -> ProbeContext:
        """This context for the check with id ``check``: the audit log names it."""
        ...

    def tcp(self) -> AbstractAsyncContextManager[Session]:
        """A TCP session to the service's port."""
        ...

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
        """One read-only request to the service (https when the service is TLS).

        ``hostname``, one of ``hostnames``, asks for the site of that name (Host
        header and SNI); the address contacted is the same. When the first ``enough``
        bytes have come, a slow or endless rest is cut (``truncated``), not a failure."""
        ...

    async def tls(self) -> TlsResult:
        """One TLS handshake with the service."""
        ...

    async def nse(self, scripts: tuple[str, ...]) -> dict[str, str]:
        """Run allow-listed Nmap scripts against the service: ``{script id: output}``.

        Only for plugins whose metadata says ``requires: [nmap]``. A script
        that produced no output is missing from the result.
        """
        ...


# Answers given in the application's place: by a rate limit (RFC 6585 section 4), a proxy
# that did not reach it, or a server that is overloaded or in maintenance (RFC 9110
# section 15.6). They say nothing about what the check asked for. A 500 is not one of
# them: there the application ran.
NOT_SERVED = (429, 502, 503, 504)


def http_gap(statuses: Sequence[int], own: Sequence[int] = ()) -> str:
    """Why the answers with ``statuses`` do not speak for the application; empty when they do.
    ``own``: those that do in spite of their status."""
    refused = [status for status in statuses if status in NOT_SERVED]
    for status in own:
        if status in refused:
            refused.remove(status)
    if not refused:
        return ""
    names = ", ".join(str(status) for status in sorted(set(refused)))
    if len(refused) == len(statuses):
        return f"HTTP {names} to every request"
    return f"HTTP {names} to {len(refused)} of {len(statuses)} requests"


# Names that say nothing about which service answers. Nmap calls a port "tcpwrapped"
# when it closes every connection at once.
_UNRECOGNISED = ("", "unknown", "tcpwrapped", "ssl")


class Plugin:
    """Base class of Python plugins. A plugin module defines ``PLUGIN = MyPlugin()``."""

    meta: PluginMeta

    def applies(self, service: Service) -> bool:
        return self.meta.applies_to.matches(service)

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        raise NotImplementedError

    def no_answer(self, service: Service, detail: str) -> list[Observation]:
        """What a check returns when the service gave it nothing to judge by: silence, a
        connection closed too early, half an answer, "too many connections".

        Raises :class:`NoResult`, because the weakness may well be there. The exception
        is a port that discovery recognised, by an answer, as a service this check is not
        for (HTTP on port 6379): the check came by the port number alone, and there is
        nothing to find.
        """
        named = (*self.meta.applies_to.services, *_UNRECOGNISED)
        if service.detection != "table" and service.name not in named:
            return []
        raise NoResult(detail)


REDIRECTS = (301, 302, 303, 307, 308)
MAX_HOPS = 3
_DEFAULT_PORTS = {"http": 80, "https": 443}


def own_path(
    ctx: ProbeContext, reference: str, base: str = "/", *, other_names: bool = True
) -> str | None:
    """The request path of a URL found in an answer, when it leads to the service itself.

    ``reference`` is a ``Location`` or a ``src`` in a page at ``base``. The service is the
    same scheme and port, under the address or the name in scope that ``ctx`` has; without
    ``other_names`` only under the one it asks by. None for every other URL, and for one
    that cannot be read or requested. The path is the page's choice, not the check's: put
    it through :func:`path_refusal` before asking for it.
    """
    scheme = "https" if ctx.service.tls else "http"
    asked = ctx.site or ctx.address
    authority = f"[{asked}]" if ":" in asked else asked
    try:
        url = urlsplit(
            urljoin(f"{scheme}://{authority}:{ctx.service.port}{base}", reference.strip())
        )
        host, port = url.hostname, url.port or _DEFAULT_PORTS.get(url.scheme)
    except ValueError:
        return None
    hosts = {asked, *((ctx.address, ctx.hostname or asked) if other_names else ())}
    if (url.scheme, port) != (scheme, ctx.service.port) or "@" in url.netloc:
        return None
    if (host or "").rstrip(".") not in {h.lower().rstrip(".") for h in hosts}:
        return None
    path = (url.path or "/") + (f"?{url.query}" if url.query else "")
    readable = path.isascii() and path.isprintable() and " " not in path and len(path) <= 512
    return path if readable and path.startswith("/") and not path.startswith("//") else None


def path_refusal(ctx: ProbeContext, path: str, name: str | None = None) -> str | None:
    """Why a check must not request ``path``, a path that an answer chose; None when it may.

    The web stage's own gate (``web.urls.request_refusal``, as for the contained browser),
    so the rules cannot drift: debug endpoints, names of state-changing actions, a path it
    cannot read, and the paths the engagement excludes for this service ("excluded").
    ``name``: the one a check that asks by several names (``ctx.visit``) asks for this path.
    """
    exclude: tuple[str, ...] = getattr(ctx, "web_exclude", ())
    exclude = getattr(ctx, "exclude_by_name", {}).get(name, exclude)
    return request_refusal("http://path.invalid" + path, exclude)


_PATH_PARAMETER = re.compile(r";[^/?]*")


def shown_path(path: str) -> str:
    """``path`` for a report: parameter names kept, values, session ids and profile tokens
    masked. A redirect can carry a code or a token in any of them."""
    url = normalize("http://path.invalid" + path, max_target=None)
    if url is None:
        return path.split("?", 1)[0].split(";", 1)[0]
    shown, mark, query = url.masked.removeprefix(str(url.origin)).partition("?")
    return _PATH_PARAMETER.sub("", shown) + mark + query


def plain_path(path: str) -> str:
    """``path`` as ``CheckRun.moved_to`` names it: :func:`shown_path` without the query. The
    same for a path that was asked for and for one read in an ``evidence.request``."""
    return shown_path(path).partition("?")[0]


EXCLUDED = " is excluded by the engagement"  # after the paths, in a check run's detail


def excluded_gap(paths: Iterable[str]) -> str:
    """The detail of :class:`NoResult` for pages the check left out because
    :func:`path_refusal` said "excluded"; empty without any. ``sussus diff`` still closes the
    findings of the check that rest on other paths."""
    shown = " ; ".join(dict.fromkeys(plain_path(path) for path in paths))
    return shown and shown + EXCLUDED


async def landing(
    ctx: ProbeContext, path: str = "/", *, headers: Mapping[str, str] | None = None
) -> tuple[list[tuple[str, HttpResponse]], str]:
    """``GET path`` and the pages of the same service it redirects to (at most
    ``MAX_HOPS``), and why the last one was not reached (empty when it was).

    An application whose ``/`` sends everyone to ``/login`` answers there. A redirect to
    another service (https, another port or host) ends the list: that page is not this
    service's. So does one from the address to a name of the host, or between two names:
    the engine asks for that site by itself. The paths are for the report
    (:func:`shown_path`).
    """
    answers: list[tuple[str, HttpResponse]] = []
    asked, shown = [path], path
    for _ in range(MAX_HOPS + 1):
        try:
            response = await ctx.http("GET", path, headers=headers)
        except OSError as exc:
            if not answers:
                raise
            return answers, f"no answer to GET {shown} ({type(exc).__name__})"
        answers.append((shown, response))
        location = response.header("location")
        if response.status not in REDIRECTS or not location:
            return answers, ""
        target = own_path(ctx, location, path, other_names=False)
        if target is None:
            return answers, ""
        there = shown_path(target)
        if (refusal := path_refusal(ctx, target)) is not None:
            if refusal == "excluded":
                return answers, excluded_gap([target])
            return answers, f"GET {shown} redirects to {there}, which a check does not request"
        if target in asked:
            return answers, f"GET {shown} redirects back to {there}"
        asked.append(target)
        path, shown = target, there
    return answers, f"more than {MAX_HOPS} redirects from GET {answers[0][0]}"


# Greedy value on a right-stripped line: a lazy "(.+?)\s*$" is quadratic in line length.
_PAIR = re.compile(r"^(\s*[\w.\-\[\]]{1,80}\s*[:=]\s*)(.+)$")


def fingerprint(data: bytes) -> str:
    """Short SHA-256 of sensitive evidence: proves what was seen without showing it."""
    return hashlib.sha256(data).hexdigest()[:16]


def answers_in_tls(data: bytes) -> bool:
    """Whether a service answered plain text with a TLS alert (RFC 5246 6.2.1 and 7.2):
    it wants TLS, which a :class:`Session` does not speak, so the check saw nothing."""
    return data[:2] == b"\x15\x03"


def redact_pairs(text: str, *, max_lines: int = 40) -> str:
    """Keep the keys of ``key=value`` / ``key: value`` lines, mask the values.

    Used for evidence that is itself sensitive (.env files, Redis INFO,
    configuration dumps): the report proves exposure without leaking it.
    """
    out: list[str] = []
    for line in text.splitlines()[:max_lines]:
        match = _PAIR.match(line.rstrip())
        if match is None:
            continue
        value = match.group(2)
        out.append(f"{match.group(1)}<{len(value)} chars masked>")
    return "\n".join(out)
