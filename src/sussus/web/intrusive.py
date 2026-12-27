"""Intrusive probes: ``web.intrusive: true`` (docs/web-app-testing.md section 5.8).

They run after the level 2 probes, on the same parameters, with a request
budget of their own. Every value is a fixed template; the only variable part
is a marker (``sus`` + 10 base32 letters) or the parameter's original value.
Per parameter, each check stops at its first positive answer.

* ``web-path-traversal`` / ``web-file-inclusion`` confirmed: only for a
  parameter level 2 found probable. At most six values that name a file every
  system has (``/etc/passwd``, ``win.ini``); a hit is a signature of that file
  that the original answer did not show. Evidence holds the signature's name,
  the template and a hash of the answer, never its content.
* ``web-ssrf``: for URL-like parameters, the URL of the callback listener;
  confirmed when the listener gets the marker. For file-like parameters the
  same URL with ``.txt`` tests remote inclusion: the listener's fixed answer in
  the response confirms ``web-file-inclusion``; the connection alone is SSRF.
  The target is never pointed at any other address.
* ``web-ssti``: only where level 2 saw the parameter reflected.
  ``M{{7*191}}x`` and ``M${7*191}x``; the hit is ``M1337x``.
* ``web-sqli`` (boolean): ``v' AND 'M'='M`` against ``v' AND 'M'='N`` (and
  ``v AND 1=1`` against ``v AND 1=2`` for a number): the true form answers as
  the original, the false one does not, twice (probable).
* ``web-command-injection`` (echo): ``echo M$((40+2))x`` after ``;``, ``|``,
  ``&&``, a newline, in backticks and in ``$()``, and a Windows ``&echo``; the
  hit is ``M42x``, which the value does not contain.
* Timing, last and one request at a time (``sussus.web.timing``): SQL delays
  for MySQL/MariaDB, PostgreSQL and SQL Server, and ``sleep`` and
  ``ping -n N 127.0.0.1`` for commands. SQL goes first where an SQL error or
  condition was seen, commands first otherwise; once one kind is found (an
  echo included) the other is not sent. The delays charge the target's time
  budget (``web.limits.time_probe_seconds``).

A parameter counts as probed (``summary["intrusive"]["probed"]``) only when
every intrusive step ran for it, timing included, and the application answered each
request (``Prober``); the report's diff closes an intrusive finding only for those.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from html import escape
from typing import Protocol

from sussus.findings.models import Confidence
from sussus.net.http import HttpResult
from sussus.plugins.api import PluginMeta, Severity
from sussus.web.checks import web_meta
from sussus.web.crawl import CrawlTarget
from sussus.web.model import Page
from sussus.web.probes import (
    _FILE_VALUE,
    FILE_NAMES,
    INCLUSION,
    TRAVERSAL,
    AnyParam,
    FormPoster,
    ProbeFetcher,
    Prober,
    StopProbes,
    Tally,
    _text,
    same_answer,
)
from sussus.web.probes import SQLI as SQLI_ERROR
from sussus.web.timing import (
    DELAY,
    Baseline,
    Template,
    TimeBudget,
    Verdict,
    baseline,
    fits_timeout,
    try_template,
)

SSRF = "web-ssrf"
# How the evidence of a remote include starts (report/diff.py tells it from a file read).
REMOTE_INCLUDE = "listener text in the answer"
SSTI = "web-ssti"
SQLI = "web-sqli"
COMMAND = "web-command-injection"
INTRUSIVE_CHECKS = (SSRF, SSTI, SQLI, COMMAND, TRAVERSAL, INCLUSION)

CALLBACK_WAIT = 3.0  # seconds to wait for the target to call back
MAX_CALLBACK_PARAMS = 20  # callback probes per target (each may wait)

SSRF_NAMES = frozenset(
    {
        "url", "uri", "link", "src", "source", "dest", "callback", "webhook", "feed", "image",
        "img", "proxy", "fetch", "load", "remote", "endpoint", "site", "host", "server",
    }
)  # fmt: skip
_ABSOLUTE_URL = re.compile(r"^(?:https?:)?//", re.IGNORECASE)
_EXTENSION = re.compile(r"\.[A-Za-z][A-Za-z0-9]{0,4}$")
_INTEGER = re.compile(r"^-?\d{1,18}$")

# The files, and the signatures that show one was read.
_FILE_SIGNATURES = (
    ("/etc/passwd", re.compile(r"root:[^:\n]{0,40}:0:0:")),
    ("win.ini", re.compile(r"\[fonts\]|; for 16-bit app support", re.IGNORECASE)),
)
_UP = "../" * 8


def _file_templates(value: str) -> list[tuple[str, str]]:
    """(value to send, the file's signature name); at most six."""
    out = [
        (_UP + "etc/passwd", "/etc/passwd"),
        ("/etc/passwd", "/etc/passwd"),
        ("..%2f" * 8 + "etc%2fpasswd", "/etc/passwd"),
    ]
    ext = _EXTENSION.search(value)
    if ext:
        out.append((_UP + "etc/passwd\x00" + ext.group(0), "/etc/passwd"))
    out.append(("..\\" * 8 + "windows\\win.ini", "win.ini"))
    out.append(("C:\\windows\\win.ini", "win.ini"))
    return out[:6]


def _echo_templates(value: str, marker: str) -> list[str]:
    echo = f"echo {marker}$((40+2))x"
    return [
        f"{value};{echo}",
        f"{value}|{echo}",
        f"{value}&&{echo}",
        f"{value}\n{echo}",
        f"{value}`{echo}`",
        f"{value}$({echo})",
        # cmd.exe expands the empty substring; a filter that only strips
        # characters cannot turn this into M42x.
        f"{value}&echo {marker}%COMSPEC:~0,0%42x",
    ]


def _sql_time_templates(value: str, marker: str) -> list[tuple[str, Template]]:
    """(database, delay -> value). Each delay runs once, not once per row: a
    derived table in MySQL, an uncorrelated subquery in PostgreSQL."""
    v, m = value, marker
    out: list[tuple[str, Template]] = []
    if _INTEGER.match(v):
        out += [
            ("MySQL", lambda d: f"{v} AND (SELECT 1 FROM (SELECT SLEEP({d})){m})"),
            ("PostgreSQL", lambda d: f"{v} AND (SELECT 1 FROM pg_sleep({d})) IS NOT NULL"),
            ("SQL Server", lambda d: f"{v};WAITFOR DELAY '0:0:{d}'--"),
        ]
    out += [
        ("MySQL", lambda d: f"{v}' AND (SELECT 1 FROM (SELECT SLEEP({d})){m}) AND '{m}'='{m}"),
        (
            "PostgreSQL",
            lambda d: f"{v}' AND (SELECT 1 FROM pg_sleep({d})) IS NOT NULL AND '{m}'='{m}",
        ),
        ("SQL Server", lambda d: f"{v}';WAITFOR DELAY '0:0:{d}'--"),
    ]
    return out


def _command_time_templates(value: str) -> list[tuple[str, Template]]:
    v = value
    return [
        ("; sleep", lambda d: f"{v};sleep {d}"),
        ("| sleep", lambda d: f"{v}|sleep {d}"),
        ("`sleep`", lambda d: f"{v}`sleep {d}`"),
        ("$(sleep)", lambda d: f"{v}$(sleep {d})"),
        ("& ping (Windows)", lambda d: f"{v}&ping -n {d + 1} 127.0.0.1"),
    ]


class Callback(Protocol):
    """The listener the target may call back (SSRF, remote inclusion).

    ``answer(marker)`` is the fixed text it serves for ``url(marker, ".txt")``;
    ``wait_for`` gives the source address of the first call, or ``None``.
    ``refused``: connections the listener turned away (its limits), so far."""

    refused: int

    def url(self, marker: str, suffix: str = "") -> str: ...

    def answer(self, marker: str) -> str: ...

    def expect(self, marker: str) -> None: ...

    async def wait_for(self, marker: str, seconds: float) -> str | None: ...


@dataclass(slots=True)
class IntrusiveResult:
    probed: list[str] = field(default_factory=list)
    params: int = 0
    requests: int = 0
    stopped: str = ""  # "", "budget", "server_errors"
    callback: str = ""  # the listener's URL base, or why there is none ("none: ...")
    callback_probes: int = 0
    callbacks: int = 0
    time_spent: float = 0.0
    time_budget: float = 0.0
    timing_skipped: dict[str, str] = field(default_factory=dict)  # key -> reason
    unanswered: int = 0  # parameters with a probe the application did not answer

    def summary(self) -> dict[str, object]:
        return {
            "params": self.params,
            "probed": self.probed,
            "not_probed": self.params - len(self.probed),
            "requests": self.requests,
            "stopped": self.stopped,
            "callback": self.callback,
            "callback_probes": self.callback_probes,
            "callbacks": self.callbacks,
            "time_spent": round(self.time_spent, 1),
            "time_budget": self.time_budget,
            "timing_skipped": dict(self.timing_skipped),
            "unanswered": self.unanswered,
        }


def _sent_forms(value: str) -> tuple[str, ...]:
    """A sent value as a page may show it again, to leave out of comparisons."""
    return (
        value,
        escape(value, quote=True),
        escape(value, quote=False),
        escape(value, quote=False).replace("'", "&#39;"),
    )


class IntrusiveProber(Prober):
    """``Prober`` plus ``run_intrusive``. Run ``run`` (level 2) first: the
    intrusive steps use what it saw (reflection, probable traversal)."""

    def __init__(
        self,
        fetcher: ProbeFetcher,
        target: CrawlTarget,
        pages: Sequence[Page],
        *,
        transport_errors: tuple[type[Exception], ...],
        budget_error: type[Exception],
        clock: Callable[[], float],
        response_timeout: float,
        time_budget: TimeBudget,
        callback_wait: float = CALLBACK_WAIT,
        stop_errors: tuple[type[Exception], ...] = (),
        poster: FormPoster | None = None,
        session: bool = False,
    ) -> None:
        super().__init__(
            fetcher,
            target,
            pages,
            transport_errors=transport_errors,
            budget_error=budget_error,
            stop_errors=stop_errors,
            poster=poster,
            session=session,
        )
        self._clock = clock
        self._response_timeout = response_timeout
        self._time = time_budget
        self._callback: Callback | None = None
        self._callback_wait = callback_wait
        self.intrusive = IntrusiveResult(time_budget=time_budget.seconds)

    # -- plumbing -----------------------------------------------------------------------

    async def _measure(self, param: AnyParam, value: str, check: str) -> float | None:
        start = self._clock()
        response = await self._send(param.with_value(value), check)
        if response is None:
            return None
        return self._clock() - start

    # -- the run ------------------------------------------------------------------------

    async def run_intrusive(
        self,
        params: Sequence[AnyParam],
        fetcher: ProbeFetcher,
        *,
        callback: Callback | None,
        callback_problem: str = "",
    ) -> IntrusiveResult:
        """``fetcher`` carries the intrusive phase's own request budget;
        without ``callback``, SSRF and remote inclusion are not tested."""
        self._fetcher = fetcher
        self._callback = callback
        result = self.intrusive
        result.callback = (
            callback.url("")
            if callback is not None
            else f"none: {callback_problem or 'not set up'}"
        )
        result.params = len(params)
        before = self.result.requests
        # These steps build on what level 2 saw (was the value reflected, is it a path?), so
        # a parameter level 2 could not finish is not finished here either.
        gaps = {p.key for p in params} - set(self.result.probed)
        tally = Tally(params)
        try:
            for param in params:
                self._start(param)
                await self._file_read(param)
                await self._via_callback(param)
                await self._ssti(param)
                await self._boolean_sqli(param)
                await self._echo(param)
                if self._gap:
                    gaps.add(param.key)
            for param in params:
                self._start(param)
                timed = await self._timing(param)
                if self._gap or param.key in gaps:
                    result.unanswered += 1
                elif timed and tally.done(param):
                    result.probed.append(param.key)
        except StopProbes as stop:
            result.stopped = stop.reason
        except Exception as exc:
            result.stopped = self._stop_reason(exc)
        result.requests = self.result.requests - before
        result.time_spent = self._time.spent
        return result

    # -- file read, callback, template ----------------------------------------------------

    async def _file_read(self, param: AnyParam) -> None:
        checks = [c for c in (TRAVERSAL, INCLUSION) if self.found(c, param.key) is not None]
        if not checks:
            return
        base = await self._baseline(param)
        if base is None:
            return
        before = _text(base)
        for value, file in _file_templates(param.value):
            response = await self._get(param, value, TRAVERSAL)
            if response is None:
                continue
            text = _text(response)
            pattern = next(p for name, p in _FILE_SIGNATURES if name == file)
            if not pattern.search(text) or pattern.search(before):
                continue
            digest = hashlib.sha256(response.body).hexdigest()
            shown = value.replace("\x00", "%00")
            for check in checks:
                self._found(
                    check,
                    param,
                    f"The parameter {param.name!r} read a file outside the application: "
                    f"the answer to {shown!r} (HTTP {response.status}) holds the signature "
                    f"of {file}, which the original answer does not.",
                    excerpt=f"signature: {file}; value: {shown}; answer sha256: {digest}",
                    cvss="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                )
            return

    async def _via_callback(self, param: AnyParam) -> None:
        callback = self._callback
        if callback is None:
            return
        name = param.name.lower()
        url_like = name in SSRF_NAMES or bool(_ABSOLUTE_URL.match(param.value))
        file_like = name in FILE_NAMES or bool(_FILE_VALUE.search(param.value))
        if not (url_like or file_like):
            return
        if self.intrusive.callback_probes >= MAX_CALLBACK_PARAMS:
            return
        self.intrusive.callback_probes += 1
        marker = self._marker(param)
        callback.expect(marker)
        response = await self._get(param, callback.url(marker, ".txt"), SSRF)
        shown = response is not None and callback.answer(marker) in _text(response)
        source = await callback.wait_for(marker, self._callback_wait)
        if source is not None:
            self.intrusive.callbacks += 1
        if shown and not url_like:
            self._found(
                INCLUSION,
                param,
                f"The parameter {param.name!r} included a remote file: the scanner's "
                "listener served a fixed text for the URL sent, and that text is in the "
                f"answer (the call came from {source or 'an unseen address'}).",
                excerpt=f"{REMOTE_INCLUDE}; call from: {source or 'not seen'}",
                cvss="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            )
        elif source is not None or shown:
            how = "and showed the answer" if shown else "(the answer was not shown)"
            self._found(
                SSRF,
                param,
                f"The parameter {param.name!r} makes the server fetch a URL it is given: "
                f"the scanner's listener got the request from {source or 'an unseen address'} "
                f"{how}.",
                excerpt=f"call from: {source or 'not seen'}; answer shown: {shown}",
            )

    async def _ssti(self, param: AnyParam) -> None:
        if param.key not in self.reflected:
            return
        for form in ("{{7*191}}", "${7*191}"):
            marker = self._marker(param)
            response = await self._get(param, f"{marker}{form}x", SSTI)
            if response is not None and f"{marker}1337x" in _text(response):
                self._found(
                    SSTI,
                    param,
                    f"The parameter {param.name!r} is evaluated by a template engine: "
                    f"{form} came back as 1337.",
                    excerpt=f"sent: <marker>{form}x; seen: <marker>1337x",
                )
                return

    # -- boolean SQL --------------------------------------------------------------------

    async def _boolean_sqli(self, param: AnyParam) -> None:
        base = await self._baseline(param)
        if base is None or base.status >= 500:
            return
        v = param.value
        m, n = self._marker(param), self._marker(param)
        forms = []
        if _INTEGER.match(v):
            forms.append(("number", f"{v} AND 1=1", f"{v} AND 1=2"))
        forms.append(("text", f"{v}' AND '{m}'='{m}", f"{v}' AND '{m}'='{n}"))
        for kind, true, false in forms:
            if await self._differs(param, base, true, false) and await self._differs(
                param, base, true, false
            ):
                self._found(
                    SQLI,
                    param,
                    f"The parameter {param.name!r} is part of an SQL condition ({kind}): an "
                    "added condition that is true gives the original answer, one that is "
                    "false gives another, twice.",
                    excerpt=f"true: {_shown(true, param, m)}; false: {_shown(false, param, m, n)}",
                    confidence=Confidence.PROBABLE,
                )
                return

    async def _differs(self, param: AnyParam, base: HttpResult, true: str, false: str) -> bool:
        drop = (*_sent_forms(param.value), *_sent_forms(true), *_sent_forms(false))
        yes = await self._get(param, true, SQLI)
        if yes is None or not same_answer(base, yes, drop):
            return False
        no = await self._get(param, false, SQLI)
        return no is not None and not same_answer(base, no, drop)

    # -- commands -----------------------------------------------------------------------

    async def _echo(self, param: AnyParam) -> None:
        for value in _echo_templates(param.value, marker := self._marker(param)):
            response = await self._get(param, value, COMMAND)
            if response is not None and f"{marker}42x" in _text(response):
                self._found(
                    COMMAND,
                    param,
                    f"The parameter {param.name!r} is run by a shell: an added echo of "
                    "40+2 came back as 42.",
                    excerpt=f"sent: {_shown(value, param, marker)!r}; seen: <m1>42x",
                )
                return

    # -- timing -------------------------------------------------------------------------

    async def _timing(self, param: AnyParam) -> bool:
        """SQL and command delays; whether every template that applies ran."""
        skipped = self.intrusive.timing_skipped

        async def measure(value: str) -> float | None:
            return await self._measure(param, value, "web-probe-timing")

        base = await baseline(measure, param.value)
        if not isinstance(base, Baseline):
            skipped[param.key] = base  # "no_answer" or "unstable"
            return False
        if not fits_timeout(base, self._response_timeout):
            skipped[param.key] = "slow"
            return False
        marker = self._marker(param)
        groups = [
            (SQLI, "delay", _sql_time_templates(param.value, marker)),
            (COMMAND, "", _command_time_templates(param.value)),
        ]
        # The kind with evidence already goes first; once one kind is found
        # the other is not sent (no SQL to a shell, no shell syntax to SQL).
        sql_seen = self.found(SQLI, param.key) or self.found(SQLI_ERROR, param.key)
        if not sql_seen:
            groups.reverse()
        for check, suffix, templates in groups:
            if self.found(COMMAND, param.key) or self.found(SQLI, param.key) == (
                Confidence.CONFIRMED
            ):
                break
            for label, template in templates:
                verdict = await try_template(measure, template, base, self._time)
                if verdict is None:
                    skipped[param.key] = "time_budget"
                    return False
                if verdict.positive:
                    name = f"{label} {suffix}".strip()
                    self._delayed(check, param, name, verdict, template, marker)
                    break
        return True

    def _delayed(
        self,
        check: str,
        param: AnyParam,
        label: str,
        verdict: Verdict,
        template: Template,
        marker: str,
    ) -> None:
        times = f"{verdict.probe:.1f} s / {verdict.control:.1f} s / {verdict.repeat:.1f} s"
        what = "an SQL statement" if check == SQLI else "a shell"
        self._found(
            check,
            param,
            f"The parameter {param.name!r} reaches {what}: a {label} of {DELAY} s and "
            f"{2 * DELAY} s delayed the answer by as much, a delay of 0 did not "
            f"({times}).",
            excerpt=f"value ({DELAY} s): {_shown(template(DELAY), param, marker)!r}; "
            f"probe/control/repeat: {times}",
        )


def _shown(value: str, param: AnyParam, *markers: str) -> str:
    """A sent value for the evidence: the original value (it may be a token)
    and the markers replaced by placeholders."""
    if param.value:
        value = value.replace(param.value, "<value>", 1)
    for i, marker in enumerate(markers):
        value = value.replace(marker, f"<m{i + 1}>")
    return value


# -- metadata -------------------------------------------------------------------------------

INTRUSIVE_METAS: tuple[PluginMeta, ...] = (
    web_meta(
        SQLI,
        "SQL injection",
        Severity.CRITICAL,
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "CWE-89",
        "A parameter becomes part of an SQL statement. Sussus showed it without reading "
        "data: confirmed means a database delay of 2 and 4 seconds, added to the value, "
        "delayed the answer by as much while a delay of 0 did not; probable means an added "
        "true condition gave the original answer and a false one did not, twice. Anyone who "
        "can send this request can read or change the database.",
        "Use parameterised queries (prepared statements) for every value, give the "
        "application's database account only the rights it needs, and show a generic error "
        "page.",
        (
            "SQL-injeksjon",
            "En parameter blir en del av en SQL-setning. Sussus viste det uten å lese data: "
            "bekreftet betyr at en databaseforsinkelse på 2 og 4 sekunder, lagt til verdien, "
            "forsinket svaret like mye, mens en forsinkelse på 0 ikke gjorde det; sannsynlig "
            "betyr at en tilføyd sann betingelse ga det opprinnelige svaret og en usann ikke, "
            "to ganger. Alle som kan sende denne forespørselen, kan lese eller endre databasen.",
            "Bruk parameteriserte spørringer (prepared statements) for alle verdier, gi "
            "applikasjonens databasekonto bare de rettighetene den trenger, og vis en generell "
            "feilside.",
        ),
        ("https://owasp.org/www-community/attacks/SQL_Injection",),
    ),
    web_meta(
        COMMAND,
        "OS command injection",
        Severity.CRITICAL,
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CWE-78",
        "A parameter is passed to a shell. Sussus added only an echo of 40+2 (seen back as "
        "42), or a sleep or a ping of 127.0.0.1 that delayed the answer by 2 and 4 seconds "
        "while a delay of 0 did not. Anyone who can send this request can run commands on "
        "the server.",
        "Do not build shell commands from request values: call the program directly with an "
        "argument list (no shell), and validate the value against an allow-list.",
        (
            "Injeksjon av operativsystemkommandoer",
            "En parameter sendes til et skall. Sussus la bare til en echo av 40+2 (sett igjen "
            "som 42), eller en sleep eller en ping av 127.0.0.1 som forsinket svaret med 2 og 4 "
            "sekunder, mens en forsinkelse på 0 ikke gjorde det. Alle som kan sende denne "
            "forespørselen, kan kjøre kommandoer på serveren.",
            "Ikke bygg skallkommandoer av verdier fra forespørselen: kall programmet direkte "
            "med en argumentliste (uten skall), og valider verdien mot en liste over tillatte "
            "verdier.",
        ),
        ("https://owasp.org/www-community/attacks/Command_Injection",),
    ),
    web_meta(
        SSTI,
        "Server-side template injection",
        Severity.HIGH,
        "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CWE-1336",
        "A parameter is evaluated as part of a server-side template: Sussus sent the "
        "expression 7*191 in template syntax and got 1337 back. Template expressions can "
        "often reach the server's objects and run code.",
        "Pass request values to templates as data, never as template source; use a "
        "sandboxed template environment.",
        (
            "Injeksjon i mal på serveren (SSTI)",
            "En parameter evalueres som en del av en mal på serveren: Sussus sendte uttrykket "
            "7*191 i malsyntaks og fikk 1337 tilbake. Maluttrykk kan ofte nå serverens "
            "objekter og kjøre kode.",
            "Send verdier fra forespørselen til maler som data, aldri som malkode; bruk et "
            "avgrenset (sandboxed) malmiljø.",
        ),
        ("https://owasp.org/www-project-web-security-testing-guide/",),
    ),
    web_meta(
        SSRF,
        "Server-side request forgery (SSRF)",
        Severity.HIGH,
        "AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N",
        "CWE-918",
        "A parameter makes the server fetch a URL it is given: Sussus sent the URL of its "
        "own short-lived listener and the server called it. An attacker can use the server "
        "to reach internal services and cloud metadata. Sussus never sent any other URL. No "
        "call is reported as not detected, not as safe: a firewall may block the way back.",
        "Fetch only URLs from an allow-list of hosts, resolve and check the address before "
        "connecting (no private, loopback or link-local ranges), and do not follow "
        "redirects.",
        (
            "Forfalskede forespørsler fra serveren (SSRF)",
            "En parameter får serveren til å hente en URL den får: Sussus sendte URL-en til sin "
            "egen kortlivede lytter, og serveren koblet seg til den. En angriper kan bruke "
            "serveren til å nå interne tjenester og metadata i skyen. Sussus sendte aldri noen "
            "annen URL. Ingen tilkobling rapporteres som ikke påvist, ikke som trygt: en "
            "brannmur kan stenge veien tilbake.",
            "Hent bare URL-er fra en liste over tillatte verter, slå opp og sjekk adressen før "
            "tilkobling (ingen private, loopback- eller link-local-adresser), og ikke følg "
            "videresendinger.",
        ),
        ("https://owasp.org/www-community/attacks/Server_Side_Request_Forgery",),
    ),
)


def intrusive_metas() -> dict[str, PluginMeta]:
    return {meta.id: meta for meta in INTRUSIVE_METAS}
