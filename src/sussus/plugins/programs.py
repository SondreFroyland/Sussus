"""Checks of one recognised web program each: a set-up never finished, no login.

``web-product`` says which program answers on a web port. A check here is a row of data
(``sussus/plugins_builtin/programs/*.yaml``; docs/web-weaknesses.md) that runs where its
program was recognised, once for each address or name it was seen at, on the pages
``web-product`` fetched and at most two more.

A row says what the weak state looks like (``weak``) **and** what the closed one looks like
(``safe``). An answer that fits neither, or both, is "cannot tell": silence is never taken
for safe, and neither is a page that comes with a 429, 502, 503 or 504 (``NOT_SERVED``).
A row that is about other versions, or about what another row already found, does not
apply, and then nothing is called safe either.

Conditions are those of ``sussus/recognition/library.py``, on the start page or on another
path that the row names, and:

- ``[at, /path, c]``: ``c`` holds for the answer from that path (``HEAD /path`` for a HEAD)
- ``[redirect, pattern]``: a redirect of the start page leads to a path on the same service
  that the pattern is found in; the row's page may be one Sussus does not ask for
- ``[json, a.b, value, ...]``: the answer is JSON and its field ``a.b`` has one of the values
- ``[field, a.b]``, ``[list, a.b]``: the field is there; it is a list ("" is the whole answer)
- ``[item, a.b, c]``: the field is a list, and ``c`` (json, field, list, all, any, not) holds
  for one of its items

Only which conditions held is kept, with the path and the status: never the answer, which
can hold a password or a key.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Annotated, Any, Literal, cast

import structlog
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator
from pydantic import model_validator as after

from sussus.audit.log import AuditError
from sussus.findings.models import Confidence, ProgramSeen, Severity
from sussus.plugins.api import (
    MAX_VISIT_FAILURES,
    NOT_SERVED,
    CweId,
    HttpResponse,
    LocalizedText,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    ProgramAt,
    SiteSeen,
    Url,
    WebVisit,
    excluded_gap,
    path_refusal,
)
from sussus.plugins.context import check_path
from sussus.plugins.yaml_plugin import safe_regex
from sussus.ratelimit.limiter import HostDegradedError
from sussus.recognition.library import HEADER_PARTS as HEADERS
from sussus.recognition.library import WHOLE_PARTS, Condition, Page, header_name, holds
from sussus.recognition.pages import redirect_target
from sussus.recognition.products import secrets_of, version_paths
from sussus.scope.guard import OutOfScopeError, PermitError
from sussus.web.urls import request_refusal

log = structlog.get_logger(__name__)

PRODUCT_CHECK = "web-product"  # recognises the programs; the checks here depend on it
START = "/"
# Paths the checks of one program may ask for at one name, besides what web-product asks for.
MAX_ASKED = 2
MAX_NAMED = 3  # and that one row may name: an answer can decide which it needs next
_STOP = (OutOfScopeError, AuditError, PermitError, HostDegradedError)
_PLACE = re.compile(r"(?:HEAD )?(/.*)")

type Truth = bool | None  # None: not known before another page is fetched


class Outcome(StrEnum):
    """What a check found at one site. The store keeps these words."""

    OPEN = "open"  # weak: whoever reaches it needs no login, or gets more than they should
    SETUP = "setup"  # weak: its set-up was never finished
    SIGN_UP = "sign_up"  # weak: a stranger can make an account, or ask for one
    PUBLIC = "public"  # weak: a part of it needs no login, which is often meant that way
    SAFE = "safe"
    UNCLEAR = "cannot_tell"
    NOT_ASKED = "not_asked"  # another path of the program asked for a login: cannot tell
    NOT_APPLICABLE = "not_applicable"  # another version, or another check says it
    ERROR = "error"

    @property
    def weak(self) -> bool:
        return self in (Outcome.OPEN, Outcome.SETUP, Outcome.SIGN_UP, Outcome.PUBLIC)


# -- conditions ---------------------------------------------------------------------


def _field(document: Any, path: str) -> tuple[bool, Any]:
    for name in path.split(".") if path else ():
        if not isinstance(document, dict) or name not in document:
            return False, None
        document = document[name]
    return True, document


def _same(value: object, wanted: object) -> bool:
    return type(value) is type(wanted) and value == wanted  # True is not 1


def _in_json(c: Condition, document: Any) -> bool:
    op = c[0]
    if op == "all":
        return all(_in_json(x, document) for x in c[1:])
    if op == "any":
        return any(_in_json(x, document) for x in c[1:])
    if op == "not":
        return not _in_json(c[1], document)
    there, value = _field(document, c[1])
    if op == "json":
        return there and any(_same(value, wanted) for wanted in c[2:])
    if op == "field":
        return there
    if op == "list":
        return isinstance(value, list)
    if op == "item":
        return isinstance(value, list) and any(_in_json(c[2], item) for item in value)
    raise ValueError(f"unknown condition {op!r}")


_JSON_OPS = frozenset({"json", "field", "list", "item"})


class _NoAnswerError(Exception):
    """A page the condition is about was asked for and gave no answer."""


class _View:
    """One site as the conditions see it. ``needs`` is a path to fetch before more is known."""

    def __init__(self, site: SiteSeen) -> None:
        self.site = site
        self.needs = ""
        self._pages: dict[int, Page] = {}

    def answer(self, place: str) -> HttpResponse | None:
        if place == START:
            return self.site.pages[-1][1]
        if place not in self.site.answers:
            on_the_way = next((a for path, a in self.site.pages if path == place), None)
            if on_the_way is None:
                self.needs = self.needs or place
            return on_the_way
        answer = self.site.answers[place]
        if answer is None:
            raise _NoAnswerError(place)
        return answer

    def page(self, answer: HttpResponse) -> Page:
        if id(answer) not in self._pages:
            self._pages[id(answer)] = Page(answer)
        return self._pages[id(answer)]

    def redirects(self) -> list[str]:
        targets = (redirect_target(answer.url, answer) for _, answer in self.site.pages)
        return [path for path in targets if path is not None]


def _document(answer: HttpResponse) -> tuple[bool, Any]:
    try:
        return True, None if answer.truncated else json.loads(answer.body)
    except (ValueError, RecursionError):
        return False, None


def judge(c: Condition, view: _View, place: str = START) -> Truth:
    """Whether ``c`` holds for the site; None when a page is needed first."""
    op = c[0]
    if op == "at":
        return judge(c[2], view, c[1])
    if op == "not":
        inner = judge(c[1], view, place)
        if inner is not False:
            return None if inner is None else False
        needs = view.needs
        unseen = _may_hold(c[1], view, place)
        view.needs = needs  # nothing is asked for on account of a cut page
        return not unseen
    if op in ("all", "any"):
        # One False settles "all" and one True settles "any", whatever is not known yet.
        settles: bool = op == "any"
        needs = view.needs
        parts = [judge(x, view, place) for x in c[1:]]
        if settles in parts:
            view.needs = needs  # so a page that another part is about is not needed for this
            return settles
        return None if None in parts else not settles
    if op == "redirect":
        return any(re.search(c[1], path) for path in view.redirects())
    answer = view.answer(place)
    if answer is None:
        return None
    if op in _JSON_OPS:
        is_json, document = _document(answer)
        return is_json and not answer.truncated and _in_json(c, document)
    return holds(c, view.page(answer), frozenset())


def _may_hold(c: Condition, view: _View, place: str) -> bool:
    """Whether ``c`` holds, or could if the answers had been read to their end: that a cut
    page does not show something is no sign that it is not there."""
    op = c[0]
    if op == "at":
        return _may_hold(c[2], view, c[1])
    if op in ("all", "any"):
        parts = (_may_hold(x, view, place) for x in c[1:])
        return all(parts) if op == "all" else any(parts)
    if op == "not":
        return not judge(c[1], view, place)
    if judge(c, view, place):
        return True
    if op == "redirect":
        return False
    answer = view.answer(place)
    if answer is None:  # a page that was not asked for
        return True
    if op in _JSON_OPS:
        return answer.truncated
    return not answer.end_read and c[1] in ("body", "response")


def _said(c: Condition) -> str:
    """The condition in words, from the row alone: nothing of an answer is in it."""
    op = c[0]
    if op in ("all", "any"):
        return (" and " if op == "all" else " or ").join(_said(x) for x in c[1:])
    if op == "not":
        return f"not {_said(c[1])}"
    if op == "at":
        return f"{c[1]}: {_said(c[2])}"
    if op == "status":
        return "status " + " or ".join(str(s) for s in c[1:])
    if op == "redirect":
        return f"it redirects to a path like {c[1]}"
    if op == "json":
        return f"{c[1] or 'the answer'} is {' or '.join(json.dumps(v) for v in c[2:])}"
    if op == "field":
        return f"it has the field {c[1]}"
    if op == "list":
        return f"{c[1] or 'the answer'} is a list"
    if op == "item":
        return f"an item of {c[1] or 'the list'} where {_said(c[2])}"
    if op == "re":
        return f"the {c[1]} matches {c[2]}"
    return f"the {c[1]} has {c[2]!r}"


def signs(c: Condition, view: _View, place: str = START) -> list[str]:
    """What of ``c`` held, in words."""
    if c[0] == "at":
        return [f"{c[1]}: {sign}" for sign in signs(c[2], view, c[1])]
    if c[0] in ("all", "any"):
        return [s for x in c[1:] if judge(x, view, place) for s in signs(x, view, place)]
    return [_said(c)]


def _check_condition(c: object, places: Sequence[str], inside: bool = False) -> None:
    """Refuse a condition that could not be judged, or that is about a page the row does
    not name. ``inside``: the condition is about an item of a JSON list."""
    if not isinstance(c, list) or not c or not isinstance(c[0], str):
        raise ValueError(f"not a condition: {c!r}")
    op, rest = c[0], c[1:]
    text = len(rest) >= 1 and isinstance(rest[0], str)
    if op in ("all", "any") and len(rest) >= 2:
        for part in rest:
            _check_condition(part, places, inside)
    elif op == "not" and len(rest) == 1:
        _check_condition(rest[0], places, inside)
    elif (op == "json" and text and len(rest) >= 2) or (
        op in ("field", "list") and text and len(rest) == 1
    ):
        pass
    elif op == "item" and text and len(rest) == 2:
        _check_condition(rest[1], places, True)
    elif inside:
        raise ValueError(f"not a condition for an item of a list: {c!r}")
    elif op == "at" and text and len(rest) == 2:
        if rest[0] not in places:
            raise ValueError(f"{rest[0]!r} is not a path in ask")
        _check_condition(rest[1], places)
    elif op == "redirect" and text and len(rest) == 1:
        safe_regex(rest[0])
    elif op == "status" and rest and all(type(s) is int for s in rest):
        pass
    elif (
        op in ("has", "hasi", "re")
        and len(rest) == 2
        and rest[0] in WHOLE_PARTS | HEADERS
        and isinstance(rest[1], str)
        and rest[1]
    ):
        if op == "re":
            safe_regex(rest[1])
        if op == "hasi" and rest[1] != rest[1].lower():
            raise ValueError(f"write the text of hasi in lower case: {rest[1]!r}")
        named = re.match(r"([A-Za-z0-9-]+):", rest[1]) if rest[0] == "header" else None
        if op == "has" and named and named[1] != header_name(named[1]):
            raise ValueError(f"the header is compared as {header_name(named[1])}: {rest[1]!r}")
    else:
        raise ValueError(f"not a condition: {c!r}")


# -- the checks ---------------------------------------------------------------------


class Versions(BaseModel):
    """Which versions a check is about. A version that was not read counts only when
    ``unread`` says so."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    since: Annotated[str, StringConstraints(pattern=r"^[0-9]+(\.[0-9]+)*$")] | None = None
    below: Annotated[str, StringConstraints(pattern=r"^[0-9]+(\.[0-9]+)*$")] | None = None
    unread: bool = False

    def hold(self, version: str) -> bool:
        if not version:
            return self.unread
        here = _numbers(version)
        return (self.since is None or here >= _numbers(self.since)) and (
            self.below is None or here < _numbers(self.below)
        )


def _numbers(version: str) -> tuple[int, ...]:
    release = re.match(r"[0-9.]*", version)
    return tuple(int(n) for n in release[0].split(".") if n) if release else ()


class ProgramSpec(BaseModel):
    """One check as its file has it."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    program: Annotated[str, StringConstraints(min_length=2, max_length=80)]
    name: str
    severity: Severity
    cvss_v31: str = ""
    cwe: tuple[CweId, ...] = ()
    description: str
    remediation: str
    references: tuple[Url, ...] = ()
    nb: LocalizedText
    # What the report calls the program when this check finds it weak.
    access: Literal["open", "setup", "sign_up", "public"]
    # One sentence for the finding. "Seen from where the scan ran" and the names follow it.
    summary: Annotated[str, StringConstraints(min_length=10, max_length=300)]
    # What is asked for besides the start page, the first being what the conditions are
    # about unless they say ``at``. "HEAD /path" for a HEAD.
    ask: tuple[str, ...] = Field(default=(), max_length=MAX_NAMED)
    weak: list[Any]
    safe: list[Any] | None  # null: no closed state exists, or none that can be trusted
    # Checks that must not have found the program weak: they say the same, or say more.
    unless: tuple[str, ...] = ()
    versions: Versions | None = None
    confidence: Confidence = Confidence.CONFIRMED
    # Ask also when another path of the program answered 401 or 403: its path has a login
    # of its own.
    after_refusal: bool = False
    # An answer it reads can hold a password, a key or private names: ``--record-dir``
    # leaves it out.
    secret: bool = False
    # The program's login covers every path, in these versions. A 401 on the start page
    # then says that it was turned on, though nothing names the program any more.
    login_covers_all: Versions | None = None
    # How the program itself refuses on the start page. Any other 401 is that of a proxy, which
    # can leave the other paths open.
    own_401: list[Any] | None = None
    # Statuses of ``NOT_SERVED`` that the program itself answers with, on the path the row asks
    # for. In every other answer with one of them nothing is a sign of ``safe``.
    own_statuses: tuple[Literal[429, 502, 503, 504], ...] = ()

    @field_validator("ask", mode="before")
    @classmethod
    def _one_or_more(cls, value: object) -> object:
        return (value,) if isinstance(value, str) else value

    @field_validator("ask")
    @classmethod
    def _askable(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for place in value:
            path = _PLACE.fullmatch(place)
            if path is None or path[1] == START:
                raise ValueError(f"not a path to ask for: {place!r}")
            why = request_refusal("http://check.invalid" + check_path(path[1]))
            if why:
                raise ValueError(f"{place!r} is a path that Sussus does not ask for ({why})")
        return value

    @after(mode="after")
    def _conditions(self) -> ProgramSpec:
        for condition in (self.weak, self.safe):
            if condition is not None:
                _check_condition(condition, (START, *self.ask))
        if self.own_401 is not None:
            _check_condition(self.own_401, (START,))
        if (self.own_401 is None) != (self.login_covers_all is None):
            raise ValueError("login_covers_all and own_401 go together")
        if self.safe is not None and self.safe == self.weak:
            raise ValueError("weak and safe are the same")
        return self


class ProgramCheck(Plugin):
    """A check of one recognised program. The engine runs it after ``web-product``
    (``run_checks``), so it applies to no service by itself."""

    def __init__(self, spec: ProgramSpec) -> None:
        self.spec = spec
        self.meta = PluginMeta(
            id=spec.id,
            name=spec.name,
            category="web",
            severity=spec.severity,
            cvss_v31=spec.cvss_v31,
            cwe=spec.cwe,
            description=spec.description,
            remediation=spec.remediation,
            references=spec.references,
            program=spec.program,
            translations={"nb": spec.nb},
        )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        raise NotImplementedError("runs after web-product (plugins/programs.py)")


@dataclass(frozen=True, slots=True)
class Judged:
    """What one check found at one site."""

    check: ProgramCheck
    site: SiteSeen
    program: ProgramAt
    outcome: Outcome
    # Paths and statuses only, or the kind of an error.
    detail: str = ""
    signs: tuple[str, ...] = ()
    request: str = ""


def _path(place: str) -> str:
    return place.removeprefix("HEAD ").partition("?")[0]


def _in_order(checks: Iterable[ProgramCheck]) -> list[ProgramCheck]:
    """Each check after the ones it gives way to."""
    left = sorted(checks, key=lambda c: c.meta.id)
    out: list[ProgramCheck] = []
    while left:
        waiting = {c.meta.id for c in left}
        ready = [c for c in left if not waiting & set(c.spec.unless)] or left[:1]
        out += ready
        left = [c for c in left if c not in ready]
    return out


def _asked(view: _View, spec: ProgramSpec) -> list[str]:
    """What the check went by: each path with the status it answered."""
    pages = view.site.pages
    out = [f"GET / answered {pages[0][1].status}"]
    if len(pages) > 1:  # not where it led: the target wrote that
        out.append(f"the page it led to answered {pages[-1][1].status}")
    for place in spec.ask:
        answer = view.site.answers.get(place) or next(
            (a for path, a in view.site.pages if path == place), None
        )
        if answer is not None:
            request = place if place.startswith("HEAD ") else f"GET {place}"
            out.append(f"{request} answered {answer.status}")
    return out


def _served(site: SiteSeen, spec: ProgramSpec) -> SiteSeen:
    """``site`` with nothing in the answers of a rate limit, a proxy or a server in
    maintenance (``NOT_SERVED``): no sign of theirs closes anything."""

    def of_the_program[T: (HttpResponse, HttpResponse | None)](answer: T) -> T:
        if answer is None or answer.status not in {*NOT_SERVED} - {*spec.own_statuses}:
            return answer
        return replace(answer, headers=(), body=b"")

    pages = [(path, of_the_program(answer)) for path, answer in site.pages]
    answers = {place: of_the_program(answer) for place, answer in site.answers.items()}
    return replace(site, pages=pages, answers=answers)


def _refused(site: SiteSeen, own: Collection[str]) -> str:
    """The first page of the program that answered 401 or 403, with its status. ``own``: the
    paths that are asked of it besides the start page."""
    # Not where the start page led: the target wrote that, and it can hold a token.
    asked = [(path if path == START else "the page it led to", a) for path, a in site.pages]
    asked += [(p, a) for p, a in site.answers.items() if a is not None and p in own]
    return next((f"{path} answered {a.status}" for path, a in asked if a.status in (401, 403)), "")


async def _judge_one(
    check: ProgramCheck,
    site: SiteSeen,
    program: ProgramAt,
    own: Collection[str],
    asked: set[str],
    visit: WebVisit,
    ctx: ProbeContext,
) -> Judged:
    """``asked``: what the program's checks have asked for at this name; this adds to it."""
    spec, view = check.spec, _View(site)
    place = spec.ask[0] if spec.ask else START

    def said(outcome: Outcome, detail: str = "", held: Sequence[str] = ()) -> Judged:
        requests = [START, *spec.ask]
        named = ", ".join(p if p.startswith("HEAD ") else f"GET {p}" for p in requests)
        return Judged(check, site, program, outcome, detail, tuple(held), named)

    while True:
        view.needs, closed = "", _View(_served(site, spec))
        try:
            weak = judge(spec.weak, view, place)
            safe = False if spec.safe is None else judge(spec.safe, closed, place)
        except _NoAnswerError as error:
            return said(Outcome.UNCLEAR, f"{error} gave no answer")
        if weak is not None and safe is not None:
            break
        refused = "" if spec.after_refusal else _refused(site, own)
        if refused:
            # What the row can say without the path it may no longer ask for.
            if safe:
                return said(Outcome.SAFE)
            return said(Outcome.NOT_ASKED, f"not asked: {refused}")
        if None in site.answers.values():
            return said(Outcome.UNCLEAR, "not asked, after a request that got no answer")
        why = visit.enough()
        if len(asked) >= MAX_ASKED:
            why = f"{len(asked)} pages of the program were asked for already"
        if why:
            return said(Outcome.UNCLEAR, f"not asked: {why}")
        needs = view.needs or closed.needs
        method, path = ("HEAD", needs[5:]) if needs.startswith("HEAD ") else ("GET", needs)
        if site.name and path_refusal(ctx, _path(needs), site.name) == "excluded":
            return said(Outcome.UNCLEAR, f"not asked: {excluded_gap([path])}")
        asked.add(needs)
        try:
            site.answers[needs] = await visit.ask(
                ctx, path, site.name, cast(Literal["GET", "HEAD"], method)
            )
        except _STOP:
            raise
        except (OSError, TimeoutError):
            site.answers[needs] = None
    if weak and not safe:
        return said(
            Outcome(spec.access), held=[*_asked(view, spec), *signs(spec.weak, view, place)]
        )
    if safe and not weak:
        return said(Outcome.SAFE)
    how = "both the open and the closed sign" if weak else "neither the open nor the closed sign"
    return said(Outcome.UNCLEAR, f"{', '.join(_asked(view, spec))}: {how}")


async def run_checks(
    checks: Sequence[ProgramCheck],
    visit: WebVisit,
    context: Callable[[str], ProbeContext],
    into: list[Judged],
) -> None:
    """Judge each site ``web-product`` looked at by the checks of the programs it saw
    there. ``into`` gets the results as they come: what was found counts, also when the
    host stops answering or the scan is stopped."""
    for site in visit.sites:
        # This one did answer: names whose servers hang do not keep it from being asked.
        visit.failures = min(visit.failures, MAX_VISIT_FAILURES - 1)
        for program in site.programs:
            weak, asked = set[str](), set[str]()
            mine = _in_order(c for c in checks if c.spec.program == program.name)
            own = {place for check in mine for place in check.spec.ask}
            own |= set(version_paths(program.name))
            for check in mine:
                spec = check.spec
                if (spec.versions is not None and not spec.versions.hold(program.version)) or (
                    weak & set(spec.unless)
                ):
                    into.append(Judged(check, site, program, Outcome.NOT_APPLICABLE))
                    continue
                try:
                    ctx = context(spec.id)
                    one = await _judge_one(check, site, program, own, asked, visit, ctx)
                except _STOP:
                    raise
                except Exception as error:  # one broken check must not stop the others
                    log.warning("program_check_error", check=spec.id, error=repr(error)[:300])
                    one = Judged(check, site, program, Outcome.ERROR, type(error).__name__)
                if one.outcome.weak:
                    weak.add(spec.id)
                into.append(one)


def observations(
    judged: Iterable[Judged],
) -> list[tuple[ProgramCheck, tuple[str, ...], Observation]]:
    """One observation for each weakness and start page: ``(check, the names it is weak at,
    what)``. Names that show the same start page share one."""
    groups: dict[tuple[str, int], list[Judged]] = {}
    for one in judged:
        groups.setdefault((one.check.meta.id, id(one.site.same_as or one.site)), []).append(one)
    out = []
    for places in groups.values():
        weak = [p for p in places if p.outcome.weak]
        if not weak:
            continue
        first = weak[0]
        where = first.site.name or ""
        seen = [f"as {p.site.name}" if p.site.name else "by address" for p in weak]
        listed = ", ".join(seen[:-1]) + (" and " if len(seen) > 1 else "") + seen[-1]
        spec = first.check.spec
        out.append(
            (
                first.check,
                tuple(p.site.name or "" for p in weak),
                Observation(
                    summary=f"{spec.summary} Seen from where the scan ran, {listed}.",
                    excerpt="\n".join(first.signs),
                    request=first.request + (f" (Host: {where})" if where else ""),
                    confidence=spec.confidence,
                    # The first of all the names, not of the weak ones: a decision about the
                    # finding stands when one of them gets a login.
                    discriminator=min(p.site.name or "" for p in places),
                ),
            )
        )
    return out


def checks_by_site(judged: Iterable[Judged]) -> Mapping[tuple[int, str], dict[str, Judged]]:
    """The results of each program at each site: ``(id(site), program)`` to check id."""
    out: dict[tuple[int, str], dict[str, Judged]] = {}
    for one in judged:
        out.setdefault((id(one.site), one.program.name), {})[one.check.meta.id] = one
    return out


def secret_paths(visit: WebVisit, checks: Iterable[ProgramCheck]) -> frozenset[str] | None:
    """The paths of the service whose answer can hold a password, a key or private names,
    going by the programs seen there. For ``--record-dir``. None: any of them can, since it
    is not known which programs there are (the check was stopped, or got no answer)."""
    if not all(site.known for site in visit.sites):
        return None
    checks, out = list(checks), set()
    for site in visit.sites:
        for program in site.programs:
            places = set(secrets_of(program.name))
            for check in checks:
                if check.spec.secret and check.spec.program == program.name:
                    places |= {_path(place) for place in check.spec.ask or (START,)}
            if START in places:
                places |= {path.partition("?")[0] for path, _ in site.pages}
            out |= places
    return frozenset(out)


def programs_seen(
    host: str,
    port: int,
    proto: Literal["tcp", "udp"],
    site: SiteSeen,
    judged: Mapping[tuple[int, str], dict[str, Judged]],
    checks: Iterable[ProgramCheck],
) -> list[ProgramSeen]:
    """What the store keeps of one site: a record for each program, or one that says none
    was recognised. A check that was not reached cannot tell."""
    checks, out = list(checks), []
    status = site.pages[-1][1].status
    # Where nothing names a program: those that would refuse a visitor with just this answer.
    refused = tuple(
        c.meta.id
        for c in checks
        if c.spec.own_401 and status == 401 and judge(c.spec.own_401, _View(site))
    )
    for program in site.programs or (ProgramAt(""),):
        results = judged.get((id(site), program.name), {})
        missed = [c.meta.id for c in checks if c.spec.program == program.name]
        covered = tuple(
            key
            for key, one in results.items()
            if (covers := one.check.spec.login_covers_all) and covers.hold(program.version)
        )
        out.append(
            ProgramSeen(
                host=host,
                port=port,
                proto=proto,
                site=site.name or "",
                program=program.name,
                product=program.product,
                version=program.version,
                status=status,
                checks=dict.fromkeys(missed, Outcome.UNCLEAR.value)
                | {key: one.outcome.value for key, one in results.items()},
                login_covers_all=covered if program.name else refused,
            )
        )
    return out


type RunStatus = Literal["ran", "no_result", "not_run", "error", "not_applicable"]


def as_run(results: Sequence[Judged | None]) -> tuple[RunStatus, str]:
    """One check on one port, over the sites that showed its program (None: not reached):
    the status of its check run and why. What it could not tell counts most."""

    def why(*outcomes: Outcome) -> str:
        said = [
            (f"{one.site.name}: " if one.site.name else "") + one.detail
            for one in results
            if one is not None and one.outcome in outcomes
        ]
        return "; ".join(dict.fromkeys(said))[:300]

    found = {None if one is None else one.outcome for one in results}
    if Outcome.ERROR in found:
        return "error", why(Outcome.ERROR)
    if found & {Outcome.UNCLEAR, Outcome.NOT_ASKED}:
        return "no_result", why(Outcome.UNCLEAR, Outcome.NOT_ASKED)
    if None in found:
        return "no_result", "not reached"
    return ("not_applicable" if found <= {Outcome.NOT_APPLICABLE} else "ran"), ""
