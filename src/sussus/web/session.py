"""The operator's session cookie for authenticated web testing (docs section 7.3).

``--web-session-file PATH`` names a file with ``name=value`` pairs, one per
line or separated by ``;`` (as a browser's developer tools copy them), for a
test account. It is read once at the start of a scan. The file must be
readable by its owner only (``chmod 600``) where the platform has such modes.

The values are never written anywhere: not to the engagement file, the
store, the audit log or the report. ``names`` (the cookie names) is what may
be recorded. The cookie goes to the origins of web targets with
``session: cookie`` only; the HTTP client keeps caller headers to the first
origin of a request, so a redirect elsewhere does not carry it.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from sussus.net.http import HttpResult
from sussus.web.urls import words

MAX_FILE = 8 * 1024
MAX_COOKIES = 50
_NAME = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$")  # an RFC 6265 token
_VALUE = re.compile(r'^"?[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]{0,4096}"?$')


class SessionFileError(ValueError):
    """The session file cannot be used. The message never holds a value."""


@dataclass(frozen=True, slots=True)
class SessionCookie:
    names: tuple[str, ...]
    header: str = field(repr=False)  # "a=1; b=2": never logged

    def record(self) -> dict[str, object]:
        return {"cookie_names": list(self.names)}


def read_session_file(path: Path) -> SessionCookie:
    try:
        info = path.stat()
    except OSError as exc:
        raise SessionFileError(f"cannot read the session file: {exc.strerror or exc}") from None
    if not path.is_file():
        raise SessionFileError("the session file is not a regular file")
    if os.name == "posix" and info.st_mode & 0o077:
        raise SessionFileError(
            "the session file must be readable by its owner only (chmod 600): it holds "
            "a session for a test account"
        )
    if info.st_size > MAX_FILE:
        raise SessionFileError(f"the session file is larger than {MAX_FILE} bytes")
    try:
        text = path.read_text("utf-8")
    except (OSError, UnicodeDecodeError):
        raise SessionFileError("the session file is not readable UTF-8 text") from None
    pairs: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        for part in line.split(";"):
            part = part.strip()
            if not part:
                continue
            name, sep, value = part.partition("=")
            name, value = name.strip(), value.strip()
            if not sep or not _NAME.fullmatch(name):
                raise SessionFileError(
                    "each entry must be name=value with a cookie name of letters, digits "
                    "and !#$%&'*+-.^_`|~"
                )
            if not _VALUE.fullmatch(value):
                raise SessionFileError(
                    f"the value of cookie {name!r} has characters a cookie cannot hold"
                )
            pairs[name] = value
    if not pairs:
        raise SessionFileError("the session file holds no name=value pair")
    if len(pairs) > MAX_COOKIES:
        raise SessionFileError(f"the session file holds more than {MAX_COOKIES} cookies")
    header = "; ".join(f"{n}={v}" for n, v in pairs.items())
    return SessionCookie(tuple(pairs), header)


# Words in a redirect's path that say the application wants a login again.
LOGIN_WORDS = frozenset(
    {"login", "logon", "signin", "auth", "authenticate", "sso",
     # Single sign-on (milestone 8 review): OAuth 2 / OpenID Connect and SAML.
     "oauth", "oauth2", "authorize", "openid", "oidc", "saml", "saml2"}
)  # fmt: skip
_LOGIN_PAIRS = frozenset({("log", "in"), ("log", "on"), ("sign", "in")})
_REDIRECTS = frozenset({301, 302, 303, 307, 308})


def session_ended(response: HttpResult) -> bool:
    """True when an answer says the session is no longer valid: a 401, or a
    redirect to a page whose path reads like a login."""
    if response.status == 401:
        return True
    if response.status not in _REDIRECTS:
        return False
    location = response.header("location") or ""
    found = words(urlsplit(location[:2048]).path)
    if any(w in LOGIN_WORDS for w in found):
        return True
    return any((found[i], found[i + 1]) in _LOGIN_PAIRS for i in range(len(found) - 1))
