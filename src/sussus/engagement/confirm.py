"""Operator confirmation of authorisation before a live scan."""

from __future__ import annotations

from collections.abc import Callable

from sussus.engagement.models import Engagement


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
