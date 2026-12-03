"""Operator confirmation of authorisation before a live scan."""

from __future__ import annotations

from collections.abc import Callable

from sussus.engagement.models import Engagement
from sussus.engagement.web import WebPlan


class AuthorizationNotConfirmedError(Exception):
    """The operator did not confirm that the engagement is authorised."""


def confirm_authorization(
    engagement: Engagement,
    *,
    supplied: str | None,
    prompt: Callable[[str], str] | None,
) -> str:
    """Require the operator to repeat the engagement id.

    Typing the id (rather than "y") makes it a deliberate act tied to one
    specific agreement. ``supplied`` is the ``--confirm-authorization`` value
    for non-interactive runs; ``prompt`` is used otherwise. Returns how the
    confirmation was given, for the audit log.
    """
    expected = engagement.info.id
    if supplied is not None:
        if supplied != expected:
            raise AuthorizationNotConfirmedError(
                "--confirm-authorization does not match the engagement id"
            )
        return "flag"
    if prompt is None:
        raise AuthorizationNotConfirmedError(
            "authorisation must be confirmed: run interactively or pass "
            "--confirm-authorization <engagement id>"
        )
    info = engagement.info
    public_note = "The scope contains PUBLIC addresses.\n" if engagement.scope.has_public else ""
    if info.basis == "own_system":
        question = (
            f"Engagement {expected}: your own systems or lab ({info.agreement_ref}).\n"
            "Type the engagement id to confirm that you own or run every target in scope: "
        )
    else:
        question = (
            f"Engagement {expected} for {info.client}, authorised by "
            f"{info.authorized_by.name} ({info.agreement_ref}).\n"
            f"{public_note}"
            "Type the engagement id to confirm you hold written authorisation: "
        )
    answer = prompt(question)
    if answer.strip() != expected:
        raise AuthorizationNotConfirmedError("engagement id did not match; nothing was scanned")
    return "interactive"


PRODUCTION_YES = frozenset({"yes", "ja"})


def confirm_production(
    engagement: Engagement,
    plan: WebPlan,
    *,
    supplied: str | None,
    prompt: Callable[[str], str] | None,
) -> str | None:
    """Require a separate yes before forms are submitted to, or intrusive probes
    sent to, a target marked ``environment: production``.

    Returns ``None`` when no production target gets either (nothing to
    confirm), otherwise how the yes was given: ``"flag"`` for
    ``--confirm-production <engagement id>``, ``"interactive"`` for a typed
    ``yes``/``ja``. Called after :func:`confirm_authorization`.
    """
    targets = plan.production_targets
    if not targets:
        return None
    expected = engagement.info.id
    if supplied is not None:
        if supplied != expected:
            raise AuthorizationNotConfirmedError(
                "--confirm-production does not match the engagement id"
            )
        return "flag"
    if prompt is None:
        raise AuthorizationNotConfirmedError(
            "a production target needs a separate confirmation: run interactively or pass "
            "--confirm-production <engagement id>"
        )
    answer = prompt(production_warning(plan) + "Type 'yes' (or 'ja') to continue: ")
    if answer.strip().lower() not in PRODUCTION_YES:
        raise AuthorizationNotConfirmedError(
            "production testing was not confirmed; nothing was scanned"
        )
    return "interactive"


def production_warning(plan: WebPlan) -> str:
    """The warning text: which production targets, and what will be done to them."""
    actions = []
    if plan.level == "full":
        actions.append("forms will be submitted and test data will be left behind")
    if plan.intrusive:
        actions.append(
            "intrusive probes will make the application sleep, echo, fetch a callback "
            "URL and read a known file"
        )
    lines = ["WARNING: PRODUCTION web application(s) in this scan:"]
    lines += [f"  - {t.label}" for t in plan.production_targets]
    lines.append("On these, " + "; ".join(actions) + ".")
    return "\n".join(lines) + "\n"
