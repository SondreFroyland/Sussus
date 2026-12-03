"""``GuardedFormSubmitter``: the only code in Sussus that sends a ``POST``.

Web level ``full`` (docs/web-app-testing.md section 6) submits forms the
crawler found. Everything else in Sussus reads; this class exists so that the
one way to change state on a target is narrow and visible:

* It sends exactly the form it is given: the form's own action URL and its
  own fields with their page defaults, one field changed (the probe), and
  optionally some fields left out (the CSRF check drops the token). It never
  builds a body from scratch.
* ``POST`` with ``application/x-www-form-urlencoded`` only. Forms with a
  password or file input, and forms whose ``_method`` field or action query
  asks for anything but ``POST`` (under any name a framework reads for it,
  PHP's mangled spellings included), are refused here whatever the caller
  decided.
* Each submission needs a ``SubmissionPermit`` from ``ScopeGuard``: issued
  only when the engagement's web level is ``full`` and a target of that origin
  lists the action path under ``forms.allow``. It is checked here against the
  form (origin, path, fingerprint) and again in the HTTP transport right
  before the bytes go out. The usual address permit, rate limit and
  ``http_request`` audit record of ``GuardedHttpClient`` apply as for a read.
* Each submission leaves a ``web_submit`` audit record: origin, path, the
  field that carried the probe, the names sent, and the markers in the value
  (never the value itself).

Only the composition roots construct a submitter, and only when the scan's
effective web level is ``full``; the web stage receives it as an argument.
"""

from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

from sussus.net.guarded import GuardedNet
from sussus.net.http import DEFAULT_MAX_BODY, GuardedHttpClient, HttpResult
from sussus.scope.guard import PermitError, SubmissionPermit

MAX_FIELDS = 100
MAX_BODY = 16 * 1024  # bytes of form body sent
REFUSED_TYPES = frozenset({"password", "file"})
# Fields a browser does not send unless clicked, or never sends as typed values.
UNSENT_TYPES = frozenset({"submit", "button", "image", "reset"})
_MARKER = re.compile(r"sus[a-z2-7]{10}")
# Names frameworks read as "treat this POST as another method" (Rails, Laravel,
# Symfony: _method; others: the header's name as a parameter).
METHOD_OVERRIDE_NAMES = frozenset(
    {"_method", "__method", "_httpmethod", "x_http_method_override", "x_http_method",
     "x_method_override"}
)  # fmt: skip


def method_override(name: str, value: str) -> str | None:
    """The method a parameter asks for when it overrides POST, else ``None``.

    The name is read as PHP reads it: leading spaces dropped, then spaces,
    dots and an unclosed ``[`` as ``_`` (`` _method`` and ``.method`` are
    ``_method`` to Laravel and Symfony); dashes too, for the header-style names.
    """
    key = re.sub(r"[ .\-\[]", "_", name.lstrip(" ").lower())
    if key not in METHOD_OVERRIDE_NAMES:
        return None
    method = value.strip().upper()
    return None if method in ("", "POST") else method


class FormRefusedError(ValueError):
    """The form or the request is one Sussus never submits; nothing was sent."""


@dataclass(frozen=True, slots=True)
class FormField:
    name: str
    type: str  # lower case, as the HTML reader gives it
    value: str  # the page's default
    checked: bool = True  # checkbox and radio: sent only when checked


@dataclass(frozen=True, slots=True)
class FormSpec:
    """A form as found on a page: its absolute action URL and its fields."""

    action: str
    fields: tuple[FormField, ...]

    @property
    def origin(self) -> str:
        return origin_of(self.action)

    @property
    def path(self) -> str:
        return urlsplit(self.action).path or "/"

    @property
    def fingerprint(self) -> str:
        """Action path, method and field names, as ``sussus.web.model.Form``."""
        names = sorted({f.name for f in self.fields if f.name})
        text = "\n".join([self.path, "post", *names])
        return hashlib.sha256(text.encode()).hexdigest()[:16]

    def refusal(self) -> str | None:
        """Why this form is never submitted, or None."""
        if len(self.fields) > MAX_FIELDS:
            return f"more than {MAX_FIELDS} fields"
        if any(f.type in REFUSED_TYPES for f in self.fields):
            return "it has a password or file input"
        query = parse_qsl(urlsplit(self.action).query, keep_blank_values=True)
        for name, value in [*((f.name, f.value) for f in self.fields), *query]:
            method = method_override(name, value)
            if method is not None:
                return f"its {name[:20]!r} parameter asks for {method[:10]!r}"
        return None


def origin_of(url: str) -> str:
    """``scheme://host[:port]`` as ``sussus.engagement.web.Origin`` writes it."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.hostname or "@" in parts.netloc:
        raise FormRefusedError("not an http(s) URL without credentials")
    host = parts.hostname.lower().rstrip(".")
    with contextlib.suppress(ValueError):
        host = ipaddress.ip_address(host).compressed
    try:
        port = parts.port
    except ValueError:
        raise FormRefusedError("the URL has an invalid port") from None
    default = 443 if scheme == "https" else 80
    shown = f"[{host}]" if ":" in host else host
    return f"{scheme}://{shown}" + ("" if port in (None, default) else f":{port}")


def form_pairs(
    spec: FormSpec, field: str, value: str, omit: Iterable[str] = ()
) -> list[tuple[str, str]]:
    """The name/value pairs a browser would send, ``field`` set to ``value``."""
    left_out = set(omit)
    names = {f.name for f in spec.fields if f.name}
    if field not in names:
        raise FormRefusedError("the probed field is not a field of the form")
    if not left_out <= names or field in left_out:
        raise FormRefusedError("only fields of the form other than the probed one can be left out")
    pairs = []
    for f in spec.fields:
        if not f.name or f.name in left_out or f.type in UNSENT_TYPES:
            continue
        if f.type in ("checkbox", "radio") and not f.checked and f.name != field:
            continue
        pairs.append((f.name, value if f.name == field else f.value))
    if not any(name == field for name, _ in pairs):
        pairs.append((field, value))  # a button's name, say: sent as if clicked
    return pairs


class GuardedFormSubmitter:
    def __init__(self, http: GuardedHttpClient, net: GuardedNet) -> None:
        self._http = http
        self._net = net

    def permit(self, spec: FormSpec) -> SubmissionPermit:
        """Ask the scope guard for this form; ``PermitError`` says why not."""
        refusal = spec.refusal()
        if refusal is not None:
            raise FormRefusedError(f"form not submitted: {refusal}")
        return self._net.guard.authorize_submission(spec.origin, spec.path, spec.fingerprint)

    async def submit(
        self,
        permit: SubmissionPermit,
        spec: FormSpec,
        field: str,
        value: str,
        *,
        omit: Iterable[str] = (),
        headers: Mapping[str, str] | None = None,
        max_body: int = DEFAULT_MAX_BODY,
        check: str = "",
    ) -> HttpResult:
        """Send the form once. Raises ``FormRefusedError`` or ``PermitError``
        before any traffic when the form or the permit does not fit."""
        refusal = spec.refusal()
        if refusal is not None:
            raise FormRefusedError(f"form not submitted: {refusal}")
        if (permit.origin, permit.path, permit.fingerprint) != (
            spec.origin,
            spec.path,
            spec.fingerprint,
        ):
            raise PermitError("the submission permit was issued for another form")
        self._net.guard.verify_submission(permit)
        pairs = form_pairs(spec, field, value, omit)
        body = urlencode(pairs, quote_via=quote).encode("ascii")
        if len(body) > MAX_BODY:
            raise FormRefusedError(f"form body over {MAX_BODY} bytes")
        markers = sorted({m for _, v in pairs for m in _MARKER.findall(v)})
        self._net.audit(
            "web_submit",
            {
                "origin": spec.origin,
                "path": spec.path,
                "fingerprint": spec.fingerprint,
                "field": field,
                "sent": [name for name, _ in pairs],
                "omitted": sorted(set(omit)),
                "markers": markers,
                "check": check,
            },
        )
        # The one caller of _submit_form by design (the architecture test).
        return await self._http._submit_form(
            spec.action, body, permit, headers=headers, max_body=max_body, check=check
        )
