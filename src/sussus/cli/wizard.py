"""``sussus new``: questions in the terminal instead of a hand-written YAML file.

The wizard only collects answers. The engagement file is built and checked by
:mod:`sussus.engagement.builder`; planning and scanning go through the same
code as ``sussus scan``.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from typing import Literal

import typer
from pydantic import TypeAdapter, ValidationError

from sussus.engagement.builder import (
    DraftError,
    EngagementDraft,
    OperatorSettings,
    check_entries,
    normalize_entry,
    split_entries,
)
from sussus.engagement.models import Instant
from sussus.scan.profiles import DEFAULT_PROFILE, ScanProfile

type Lang = Literal["nb", "en"]

TEXT: dict[str, dict[str, str]] = {
    "nb": {
        "intro": "Ny skann. Svar på spørsmålene; trykk Enter for å bruke verdien i [klammer].",
        "mode": "Hva skal testes?",
        "mode_own": "Eget system eller lab (bare private adresser)",
        "mode_agreement": "Kundeoppdrag med skriftlig avtale",
        "choice": "Velg nummer",
        "bad_choice": "Velg et av tallene over.",
        "targets": "Mål (IP-adresser, nett som 10.0.0.0/24, områder eller vertsnavn)",
        "exclusions": "Unntak som aldri skal røres (IP-er/nett, Enter for ingen)",
        "none": "",
        "operator_name": "Ditt navn (operatør)",
        "operator_contact": "Din kontaktadresse (e-post, sendes i User-Agent)",
        "client": "Kunde",
        "auth_name": "Autorisert av (navn)",
        "auth_role": "Rolle",
        "auth_contact": "Kontakt (e-post/telefon)",
        "agreement": "Avtalereferanse (f.eks. «SoW 2026-014, signert 2026-11-20»)",
        "public": "Målene inneholder OFFENTLIGE adresser. Dekker avtalen dem?",
        "window_now": "Start nå og la tidsvinduet vare i 8 timer?",
        "window_start": "Start (f.eks. 2026-12-05T18:00:00+01:00)",
        "window_end": "Slutt (f.eks. 2026-12-06T06:00:00+01:00)",
        "speed": "Hastighet",
        "speed_gentle": "Skånsom (2 forespørsler/s per vert)",
        "speed_normal": "Normal (5 forespørsler/s per vert)",
        "speed_fast": "Rask (20 forespørsler/s per vert, for lab)",
        "profile": "Skannmal",
        "web": "Test av webapplikasjoner (XSS, CSRF og lignende)",
        "web_off": "Av",
        "web_passive": "Passiv: gjennomsøk sidene med GET og les dem (anbefalt)",
        "web_active": "Aktiv: også ufarlige markører i parametere og headless nettleser",
        "web_full": "Full: også innsending av skjemaer du lister opp (legger igjen testdata)",
        "web_targets": "Webapplikasjoner (grunn-URL-er, f.eks. https://app.example/)",
        "web_environment": "Hva slags miljø er dette?",
        "env_test": "Test",
        "env_staging": "Staging",
        "env_production": "Produksjon",
        "web_intrusive": (
            "Inngripende prober også (tidsbasert SQL-injeksjon, kommandoinjeksjon, SSRF, "
            "path traversal og file inclusion)?"
        ),
        "web_forms": "Skjema-stier som kan sendes inn (f.eks. /kommentarer, * for alle)",
        "problems": "Dette må rettes:",
        "start_now": "Starte skannet nå?",
        "later": "Kjør det senere med:",
        "written": "Oppdragsfil skrevet:",
    },
    "en": {
        "intro": "New scan. Answer the questions; press Enter to use the value in [brackets].",
        "mode": "What will you test?",
        "mode_own": "Your own system or lab (private addresses only)",
        "mode_agreement": "A client engagement with a written agreement",
        "choice": "Choose a number",
        "bad_choice": "Choose one of the numbers above.",
        "targets": "Targets (IP addresses, networks such as 10.0.0.0/24, ranges or hostnames)",
        "exclusions": "Exclusions never to touch (IPs/networks, Enter for none)",
        "none": "",
        "operator_name": "Your name (operator)",
        "operator_contact": "Your contact address (e-mail, sent in the User-Agent)",
        "client": "Client",
        "auth_name": "Authorised by (name)",
        "auth_role": "Role",
        "auth_contact": "Contact (e-mail/phone)",
        "agreement": "Agreement reference (e.g. 'SoW 2026-014, signed 2026-11-20')",
        "public": "The targets include PUBLIC addresses. Does the agreement cover them?",
        "window_now": "Start now, with a time window of 8 hours?",
        "window_start": "Start (e.g. 2026-12-05T18:00:00+01:00)",
        "window_end": "End (e.g. 2026-12-06T06:00:00+01:00)",
        "speed": "Speed",
        "speed_gentle": "Gentle (2 requests/s per host)",
        "speed_normal": "Normal (5 requests/s per host)",
        "speed_fast": "Fast (20 requests/s per host, for a lab)",
        "profile": "Scan profile",
        "web": "Web application testing (XSS, CSRF and similar)",
        "web_off": "Off",
        "web_passive": "Passive: crawl the pages with GET and read them (recommended)",
        "web_active": "Active: also inert markers in parameters and a headless browser",
        "web_full": "Full: also submit the forms you list (leaves test data behind)",
        "web_targets": "Web applications (base URLs, e.g. https://app.example/)",
        "web_environment": "What kind of environment is this?",
        "env_test": "Test",
        "env_staging": "Staging",
        "env_production": "Production",
        "web_intrusive": (
            "Intrusive probes too (time-based SQL injection, command injection, SSRF, "
            "path traversal and file inclusion)?"
        ),
        "web_forms": "Form paths that may be submitted (e.g. /comments, * for all)",
        "problems": "Please fix:",
        "start_now": "Start the scan now?",
        "later": "Run it later with:",
        "written": "Engagement file written:",
    },
}


def choose[T](lang: Lang, question: str, options: Sequence[tuple[T, str]], default: T) -> T:
    """A numbered menu; returns the value of the chosen option."""
    t = TEXT[lang]
    typer.echo(question)
    for number, (_, label) in enumerate(options, start=1):
        typer.echo(f"  {number}) {label}")
    values = [value for value, _ in options]
    default_number = values.index(default) + 1 if default in values else 1
    while True:
        answer = typer.prompt(t["choice"], default=str(default_number))
        if answer.strip().isdigit() and 1 <= int(answer) <= len(options):
            return values[int(answer) - 1]
        typer.echo(t["bad_choice"])


def _ask_entries(lang: Lang, key: str, default: str, *, required: bool, what: str) -> list[str]:
    while True:
        text = typer.prompt(TEXT[lang][key], default=default, show_default=bool(default))
        entries = [normalize_entry(e) for e in split_entries(text)]
        for _, note in entries:
            if note:
                typer.echo(f"  note: {note}")
        values = [entry for entry, _ in entries]
        problems = check_entries(values, what=what)
        if required and not values:
            problems.append(f"{what}: at least one is required")
        if not problems:
            return values
        for problem in problems:
            typer.echo(f"  {problem}")


def _ask_instant(lang: Lang, key: str) -> datetime:
    adapter: TypeAdapter[datetime] = TypeAdapter(Instant)
    while True:
        try:
            return adapter.validate_python(typer.prompt(TEXT[lang][key]))
        except ValidationError as exc:
            typer.echo(f"  {exc.errors()[0]['msg']}")


def _text(lang: Lang, key: str, default: str) -> str:
    return str(typer.prompt(TEXT[lang][key], default=default or None, show_default=bool(default)))


def _ask_web(lang: Lang, draft: EngagementDraft) -> None:
    t = TEXT[lang]
    draft.web_level = choose(
        lang,
        t["web"],
        [
            ("off", t["web_off"]),
            ("passive", t["web_passive"]),
            ("active", t["web_active"]),
            ("full", t["web_full"]),
        ],
        draft.web_level,
    )
    if draft.web_level == "off":
        return
    required = draft.web_level in ("active", "full")
    while True:
        text = str(
            typer.prompt(
                t["web_targets"],
                default=" ".join(draft.web_targets) or ("" if required else "-"),
                show_default=bool(draft.web_targets),
            )
        )
        urls = [u for u in split_entries(text) if u != "-"]
        if urls or not required:
            draft.web_targets = urls
            break
    if draft.web_targets:
        draft.web_environment = choose(
            lang,
            t["web_environment"],
            [
                ("test", t["env_test"]),
                ("staging", t["env_staging"]),
                ("production", t["env_production"]),
            ],
            draft.web_environment,
        )
    draft.web_intrusive = required and typer.confirm(t["web_intrusive"], default=False)
    if draft.web_level == "full":
        text = str(typer.prompt(t["web_forms"], default=" ".join(draft.web_forms_allow) or "*"))
        draft.web_forms_allow = split_entries(text)


def ask(
    lang: Lang,
    settings: OperatorSettings,
    profiles: Mapping[str, ScanProfile],
    *,
    profile_id: str | None,
    check: Callable[[EngagementDraft], None],
) -> tuple[EngagementDraft, ScanProfile]:
    """Ask until ``check`` accepts the answers (it raises :class:`DraftError` otherwise)."""
    t = TEXT[lang]
    typer.echo(t["intro"])
    draft = EngagementDraft(
        operator_name=settings.operator_name,
        operator_contact=settings.operator_contact,
        client=settings.client,
        authorized_by_name=settings.authorized_by_name,
        authorized_by_role=settings.authorized_by_role,
        authorized_by_contact=settings.authorized_by_contact,
        speed="gentle"
        if settings.speed == "gentle"
        else "fast"
        if settings.speed == "fast"
        else "normal",
        language=lang,
    )
    while True:
        typer.echo("")
        draft.mode = choose(
            lang,
            t["mode"],
            [("own_system", t["mode_own"]), ("agreement", t["mode_agreement"])],
            draft.mode,
        )
        draft.targets = _ask_entries(
            lang, "targets", " ".join(draft.targets), required=True, what="target"
        )
        draft.exclusions = _ask_entries(
            lang, "exclusions", " ".join(draft.exclusions), required=False, what="exclusion"
        )
        draft.operator_name = _text(lang, "operator_name", draft.operator_name)
        draft.operator_contact = _text(lang, "operator_contact", draft.operator_contact)
        if draft.mode == "agreement":
            draft.client = _text(lang, "client", draft.client)
            draft.authorized_by_name = _text(lang, "auth_name", draft.authorized_by_name)
            draft.authorized_by_role = str(
                typer.prompt(t["auth_role"], default=draft.authorized_by_role)
            )
            draft.authorized_by_contact = _text(lang, "auth_contact", draft.authorized_by_contact)
            draft.agreement_ref = _text(lang, "agreement", draft.agreement_ref)
        if typer.confirm(t["window_now"], default=True):
            draft.window_start = draft.window_end = None
        else:
            draft.window_start = _ask_instant(lang, "window_start")
            draft.window_end = _ask_instant(lang, "window_end")
        draft.speed = choose(
            lang,
            t["speed"],
            [
                ("gentle", t["speed_gentle"]),
                ("normal", t["speed_normal"]),
                ("fast", t["speed_fast"]),
            ],
            draft.speed,
        )
        _ask_web(lang, draft)
        if profile_id is not None and profile_id in profiles:
            profile = profiles[profile_id]
        else:
            default = settings.profile if settings.profile in profiles else DEFAULT_PROFILE
            chosen = choose(
                lang,
                t["profile"],
                [
                    (p.id, f"{p.text(lang).name} - {p.text(lang).description}")
                    for p in profiles.values()
                ],
                default,
            )
            profile = profiles[chosen]
        try:
            check(draft)
            return draft, profile
        except DraftError as exc:
            problems = exc.problems
        if (
            draft.mode == "agreement"
            and not draft.allow_public
            and any("public" in p for p in problems)
            and typer.confirm(t["public"], default=False)
        ):
            draft.allow_public = True
            try:
                check(draft)
                return draft, profile
            except DraftError as again:
                problems = again.problems
        typer.echo(t["problems"])
        for problem in problems:
            typer.echo(f"  - {problem}")
