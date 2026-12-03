"""The session file reader and the session-end test (no network)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from sussus.net.http import HttpResult
from sussus.web.session import SessionFileError, read_session_file, session_ended

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")


def write(tmp_path: Path, text: str, mode: int = 0o600) -> Path:
    path = tmp_path / "session"
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    return path


def test_lines_and_browser_copies_are_read(tmp_path: Path) -> None:
    text = '# test account\nsid=abc123\n\nPHPSESSID=x; csrftoken="q-1"\nsid=newer\n'
    cookie = read_session_file(write(tmp_path, text))
    assert cookie.names == ("sid", "PHPSESSID", "csrftoken")
    assert cookie.header == 'sid=newer; PHPSESSID=x; csrftoken="q-1"'
    assert "abc123" not in repr(cookie) and "newer" not in repr(cookie)
    assert cookie.record() == {"cookie_names": ["sid", "PHPSESSID", "csrftoken"]}


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "no name=value pair"),
        ("# only a comment\n", "no name=value pair"),
        ("justaname\n", "each entry must be name=value"),
        ("bad name=1\n", "each entry must be name=value"),
        ("sid=has space\n", "cookie 'sid' has characters"),
        ("sid=a,b\n", "cookie 'sid' has characters"),
        ("sid=a\\b\n", "cookie 'sid' has characters"),
        ("sid=line\rbreak\n", "each entry must be name=value"),
    ],
)
def test_malformed_files_are_refused_without_their_values(
    tmp_path: Path, text: str, message: str
) -> None:
    with pytest.raises(SessionFileError, match=message) as caught:
        read_session_file(write(tmp_path, text))
    for secret in ("space", "a,b", "a\\b", "break"):
        assert secret not in str(caught.value)


def test_limits(tmp_path: Path) -> None:
    many = "\n".join(f"c{i}=v" for i in range(51))
    with pytest.raises(SessionFileError, match="more than 50 cookies"):
        read_session_file(write(tmp_path, many))
    with pytest.raises(SessionFileError, match="larger than"):
        read_session_file(write(tmp_path, "a=" + "b" * 9000))
    with pytest.raises(SessionFileError, match="not readable UTF-8"):
        path = tmp_path / "bin"
        path.write_bytes(b"sid=\xff\xfe")
        path.chmod(0o600)
        read_session_file(path)
    with pytest.raises(SessionFileError, match="cannot read"):
        read_session_file(tmp_path / "missing")
    with pytest.raises(SessionFileError, match="not a regular file"):
        read_session_file(tmp_path)


@posix_only
@pytest.mark.parametrize("mode", [0o640, 0o604, 0o660, 0o666])
def test_a_file_others_can_read_is_refused(tmp_path: Path, mode: int) -> None:
    with pytest.raises(SessionFileError, match="chmod 600"):
        read_session_file(write(tmp_path, "sid=1", mode))


@posix_only
def test_owner_only_modes_are_accepted(tmp_path: Path) -> None:
    assert read_session_file(write(tmp_path, "sid=1", 0o400)).names == ("sid",)


def answer(status: int, location: str | None = None) -> HttpResult:
    headers = (("location", location),) if location is not None else ()
    return HttpResult("http://10.0.0.1/app/", "10.0.0.1", status, headers, b"", False)


@pytest.mark.parametrize(
    ("status", "location", "ended"),
    [
        (401, None, True),
        (302, "/login?next=/app/", True),
        (303, "https://10.0.0.1/account/sign-in", True),
        (302, "/users/signIn", True),
        (307, "/auth/realms/x", True),
        (301, "/Log_On.aspx", True),
        (302, "https://idp.test/oauth2/authorize?client_id=x", True),
        (302, "/saml2/idp/redirect", True),
        (302, "/oidc/start", True),
        (302, "/app/dashboard", False),
        (302, "/blog/logins-are-hard?x", False),
        (302, "/?page=login", False),  # only the path is read
        (200, None, False),
        (403, None, False),
        (302, None, False),
    ],
)
def test_session_end(status: int, location: str | None, ended: bool) -> None:
    assert session_ended(answer(status, location)) is ended
