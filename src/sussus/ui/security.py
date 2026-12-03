"""Who may use the web UI, and protection against other web pages.

The UI listens on 127.0.0.1 only, but that alone is not enough:

* other users of the same machine can connect to the port, so every request
  needs the session cookie, which a browser gets only by opening the link
  with the secret token that ``sussus ui`` prints for its operator;
* a web page in the operator's browser can send requests to 127.0.0.1
  (cross-site request forgery), so the cookie is ``SameSite=Strict`` and
  every POST also carries a per-process CSRF token and a matching ``Origin``;
* a hostile DNS name can be rebound to 127.0.0.1 (DNS rebinding), so the
  ``Host`` header must name the loopback address or ``localhost``.

Responses carry a strict Content-Security-Policy: no inline script, nothing
from other origins, no framing.
"""

from __future__ import annotations

import hmac
import secrets
from dataclasses import dataclass, field

from sussus.ui.http import UiRequest, UiResponse

COOKIE = "sussus_ui"

# For the UI's own pages. Reports have their own policy (see REPORT_CSP).
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)
# The HTML report is one self-contained file with inline CSS and no script.
REPORT_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)


def _equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


@dataclass(slots=True)
class Gate:
    port: int
    token: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    session: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    csrf: str = field(default_factory=lambda: secrets.token_urlsafe(32))

    @property
    def origins(self) -> tuple[str, ...]:
        return (f"http://127.0.0.1:{self.port}", f"http://localhost:{self.port}")

    @property
    def start_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/?token={self.token}"

    def host_ok(self, request: UiRequest) -> bool:
        return request.header("host") in (f"127.0.0.1:{self.port}", f"localhost:{self.port}")

    def token_ok(self, value: str) -> bool:
        return bool(value) and _equal(value, self.token)

    def signed_in(self, request: UiRequest) -> bool:
        cookie = request.cookies().get(COOKIE, "")
        return bool(cookie) and _equal(cookie, self.session)

    def post_ok(self, request: UiRequest, form: dict[str, list[str]]) -> bool:
        """CSRF token in the form, and an Origin (when the browser sends one) of this UI."""
        origin = request.header("origin")
        if origin and origin not in self.origins:
            return False
        sent = (form.get("csrf") or [""])[-1]
        return bool(sent) and _equal(sent, self.csrf)

    def session_cookie(self) -> str:
        return f"{COOKIE}={self.session}; HttpOnly; SameSite=Strict; Path=/"


def harden(response: UiResponse, *, csp: str = CSP) -> UiResponse:
    """Headers every UI response carries."""
    present = {name.lower() for name, _ in response.headers}
    extra = [
        ("Content-Security-Policy", csp),
        ("X-Frame-Options", "DENY"),
        ("X-Content-Type-Options", "nosniff"),
        # "no-referrer" would make browsers send "Origin: null" on form posts.
        ("Referrer-Policy", "same-origin"),
        ("Cache-Control", "no-store"),
        ("Cross-Origin-Opener-Policy", "same-origin"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
    ]
    response.headers += [(k, v) for k, v in extra if k.lower() not in present]
    return response
