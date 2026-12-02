"""Secret redaction in log events."""

from __future__ import annotations

import dataclasses
import json
import re
import time
from collections.abc import Iterator
from typing import Any
from urllib.parse import quote, quote_plus, urlencode

import httpx
import pytest
import structlog

from sussus.logging import (
    REDACTED,
    REDACTION_FAILED,
    TRUNCATED,
    RedactingRenderer,
    RedactionProcessor,
    collect_secrets,
    configure_logging,
    is_credential_key,
    redact,
    unredactable_secret_names,
)

LOG_KEY = "abcd1234-ef56-7890-secretkeyvalue"
URL = f"https://api.test/?apiKey={LOG_KEY}"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
NO_SECRETS: frozenset[str] = frozenset()


@dataclasses.dataclass
class _Config:
    nvd: str


@dataclasses.dataclass
class _Login:
    password: str


@dataclasses.dataclass
class _Settings:
    settings: dict[str, str]


def _count_walked(value: object) -> int:
    """Number of values in a redacted event that were let through, not cut off."""
    if isinstance(value, dict):
        return 1 + sum(_count_walked(item) for item in value.values())
    if isinstance(value, list):
        return 1 + sum(_count_walked(item) for item in value)
    return 0 if value == TRUNCATED else 1


class _Hostile:
    """An object that cannot even be printed."""

    def __repr__(self) -> str:
        raise RuntimeError("no repr for you")


class _BrokenMapping(dict[str, str]):
    def items(self) -> Any:
        raise RuntimeError("cannot iterate")


class TestRedaction:
    def test_collects_only_sussus_credentials(self) -> None:
        env = {
            "SUSSUS_NVD_API_KEY": "abcdef-123456",
            "SUSSUS_LANG": "nb-NO-long-value",
            "OTHER_TOKEN": "zzzzzzzzzz",
            "SUSSUS_TOKEN": "x",
        }
        assert collect_secrets(env) == frozenset({"abcdef-123456"})

    def test_values_and_secret_named_fields_are_scrubbed(self) -> None:
        secrets = frozenset({"abcdef-123456"})
        event = {
            "event": "GET https://api.test/?apiKey=abcdef-123456",
            "headers": {"apiKey": "abcdef-123456", "Accept": "*/*"},
            "password": "hunter2",
            "nested": [{"note": "key is abcdef-123456"}],
            "count": 3,
        }
        cleaned = redact(event, secrets)
        assert "abcdef-123456" not in json.dumps(cleaned)
        assert "hunter2" not in json.dumps(cleaned)
        assert cleaned["headers"]["apiKey"] == REDACTED
        assert cleaned["headers"]["Accept"] == "*/*"
        assert cleaned["count"] == 3

    def test_secret_that_is_a_prefix_of_another_leaves_no_tail(self) -> None:
        short, long = "hunter2hunter2", "hunter2hunter2-EXTRA-TAIL"
        # Set iteration order depends on the hash seed; vary the layout so the
        # test does not pass by luck.
        for filler in range(50):
            secrets = frozenset({short, long, f"filler-{filler:04d}"})
            assert redact(f"pw is {long}", secrets) == f"pw is {REDACTED}"

    @pytest.mark.parametrize(
        "secret",
        [
            'quote"and\\backslash',
            "it's a secret",
            "blåbærsyltetøy",
            "tab\there",
            "a+b/c=d&e f",
            "my secret pass phrase",
            "Ab/cd+ef==Zz9-secretvalue",
            "blåbær#syltetøy 1",
            "ends-in-a-backslash\\",
        ],
    )
    def test_known_secret_is_found_in_every_spelling_a_renderer_produces(self, secret: str) -> None:
        secrets = frozenset({secret})
        spellings = [
            secret,
            repr(secret),
            repr({"k": [secret, '"']}),
            json.dumps({"k": secret}),
            json.dumps({"k": secret}, ensure_ascii=False),
            f"https://x.test/?q={quote(secret, safe='')}",
            repr(RuntimeError(secret)),
        ]
        for text in spellings:
            cleaned = redact(text, secrets)
            assert REDACTED in cleaned, text
            assert secret not in cleaned

    @pytest.mark.parametrize(
        "secret",
        [
            "my secret pass phrase",
            "Ab/cd+ef==Zz9-secretvalue",
            "blåbær#syltetøy 1",
            "a+b/c=d&e f",
            "tilde~dash-dot.under_score",
            'quote"and\\backslash',
        ],
    )
    def test_known_secret_is_found_however_a_url_encoder_wrote_it(self, secret: str) -> None:
        # Encoders disagree: quote() keeps "/", quote_plus(), urlencode() and
        # httpx parameters write a space as "+", and hex digits may be lower-case.
        # Only quote(secret, safe="") used to be recognised.
        strict = quote(secret, safe="")
        encoded = {
            "quote, nothing safe": strict,
            "quote, default": quote(secret),
            "quote_plus": quote_plus(secret),
            "urlencode": urlencode({"q": secret})[2:],
            "httpx parameter": str(httpx.URL("https://x.test/", params={"q": secret})).split(
                "?q=", 1
            )[1],
            "httpx path": httpx.URL(f"https://x.test/{quote(secret)}").raw_path.decode()[1:],
            "lower-case hex": re.sub("%[0-9A-F]{2}", lambda match: match.group().lower(), strict),
            "all punctuation encoded": re.sub(
                "[-._~]", lambda match: f"%{ord(match.group()):02X}", strict
            ),
        }
        for encoder, spelling in encoded.items():
            text = f"Client error '401' for url 'https://x.test/a?k={spelling}&page=2'"
            assert redact(text, frozenset({secret})) == (
                f"Client error '401' for url 'https://x.test/a?k={REDACTED}&page=2'"
            ), encoder

    def test_secret_ending_in_a_backslash_leaves_no_half_escape_behind(self) -> None:
        # Written as JSON the backslash is doubled. Taking only the first of the
        # two would leave ``\"``: the closing quote of the string, escaped.
        secret = "ends-in-a-backslash\\"
        assert redact(json.dumps({"k": secret}), frozenset({secret})) == f'{{"k": "{REDACTED}"}}'

    def test_empty_secret_is_ignored(self) -> None:
        assert redact("nothing to hide", frozenset({""})) == "nothing to hide"

    @pytest.mark.parametrize(
        "value",
        [
            RuntimeError(f"bad apiKey={LOG_KEY}"),
            LOG_KEY.encode(),
            bytearray(LOG_KEY.encode()),
            memoryview(LOG_KEY.encode()),
            (LOG_KEY, 1),
            {LOG_KEY},
            frozenset({LOG_KEY}),
            _Config(nvd=LOG_KEY),
            {f"X-{LOG_KEY}": "v"},
            {LOG_KEY.encode(): "v"},
            {(LOG_KEY, 1): "v"},
            {7: LOG_KEY, None: [LOG_KEY], 1.5: {"deep": (LOG_KEY,)}},
            [("nested", RuntimeError(LOG_KEY))],
            {"cfg": {"inner": [_Config(nvd=LOG_KEY)]}},
        ],
        ids=[
            "exception",
            "bytes",
            "bytearray",
            "memoryview",
            "tuple",
            "set",
            "frozenset",
            "dataclass",
            "str-key",
            "bytes-key",
            "tuple-key",
            "non-string-keys",
            "nested-exception",
            "nested-object",
        ],
    )
    def test_secret_in_non_string_values_and_keys_is_scrubbed(self, value: object) -> None:
        cleaned = redact({"field": value}, frozenset({LOG_KEY}))
        rendered = json.dumps(cleaned)  # the result is plain JSON, whatever went in
        assert LOG_KEY not in rendered
        assert LOG_KEY not in repr(cleaned)
        assert REDACTED in rendered

    def test_plain_values_keep_their_type(self) -> None:
        event = {"count": 3, "ratio": 0.5, "ok": True, "none": None, 5: "five"}
        assert redact(event, NO_SECRETS) == event


class TestCredentialKeyNames:
    @pytest.mark.parametrize(
        "name",
        [
            "password",
            "PASSWORD",
            "passwd",
            "db_password",
            "userPassword",
            "pwd",
            "secret",
            "client_secret",
            "token",
            "access_token",
            "accessToken",
            "X-Auth-Token",
            "csrf-token",
            "apiKey",
            "api_key",
            "APIKey",
            "X-API-Key",
            "apikey",
            "SUSSUS_NVD_API_KEY",
            "private_key",
            "secretKey",
            "Authorization",
            "Proxy-Authorization",
            "Cookie",
            "Set-Cookie",
            "cookies",
            "credentials",
            "auth",
            # A trailing number or storage word does not make it harmless.
            "password2",
            "password_1",
            "new_password1",
            "passwd_new",
            "password_confirmation",
            "password_hash",
            "private_key_pem",
            "signing_key_pem",
            "secret_key_base",
            "token_value",
            "api_key_value",
            "apikey1",
            "client_secret_value",
            "session_key_hex",
            "x_api_key_raw",
            "accessTokenEncoded",
            "Cookie2",
        ],
    )
    def test_credential_names_are_recognised(self, name: str) -> None:
        assert is_credential_key(name)
        assert redact({name: "s3cr3t-value"}, NO_SECRETS) == {name: REDACTED}

    @pytest.mark.parametrize(
        "name",
        [
            "key",
            "keys",
            "keyword",
            "host_key_algorithms",
            "public_key_bits",
            "public_key",
            "token_bucket_tokens",
            "token_type",
            "set-cookie-flags",
            "cookie_count",
            "password_field_found",
            "secret_scanning_enabled",
            "requires_auth",
            "authorization_required",
            "monkey",
            "event",
            "",
            "p" * 5000,
            # Ignoring a trailing number or storage word must not create matches.
            "key1",
            "public_key_pem",
            "file_hash",
            "sha256",
            "page2",
            "oauth2",
            "token_count",
            "hash",
            "value",
            "2",
        ],
    )
    def test_harmless_names_are_not_hidden(self, name: str) -> None:
        assert not is_credential_key(name)

    def test_numbered_credential_parameter_is_scrubbed_in_text(self) -> None:
        cleaned = redact("POST /login user=ola&password2=hunter2&page2=3", NO_SECRETS)
        assert cleaned == f"POST /login user=ola&password2={REDACTED}&page2=3"

    def test_diagnostic_fields_of_a_scanner_stay_readable(self) -> None:
        event = {
            "keys": 3,
            "keyword": "ssh",
            "host_key_algorithms": ["ssh-rsa"],
            "public_key_bits": 1024,
            "token_bucket_tokens": 4.0,
            "set-cookie-flags": "Secure missing",
            "password_field_found": True,
            "key": "http-title",
        }
        assert redact(event, NO_SECRETS) == event


class TestTokenPatterns:
    @pytest.mark.parametrize(
        ("text", "secret"),
        [
            (f"Authorization: Bearer {JWT}", JWT),
            ("authorization: bearer abcDEF123456", "abcDEF123456"),
            ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("Authorization: Basic YWRtaW46YWRtaW4=", "YWRtaW46YWRtaW4"),
            ("header='BEARER 0123456789abcdef'", "0123456789abcdef"),
            ("Bearer " + "abcdefghijkl" * 2, "abcdefghijkl" * 2),
            ("Bearer mytoken.signature", "mytoken.signature"),
            ("https://x.test/cb?access_token=s3cr3t-not-in-env&page=2", "s3cr3t-not-in-env"),
            ("GET /rest?apiKey=AbC123xyz HTTP/1.1", "AbC123xyz"),
            ("path=/login?token=tok-12345#frag", "tok-12345"),
            ("retry url=http://h/?a=1&client_secret=zzTop99&b=2", "zzTop99"),
            ("form body: user=ola&password=hunter2", "hunter2"),
            ("Cfg(nvd_api_key='k-98765', lang='nb')", "k-98765"),
            ('{"note": "pwd=\'letmein\'"}', "letmein"),
            ("--password=Sup3rS3cret --verbose", "Sup3rS3cret"),
            ("https://ola:hunter2@intranet.test/path", "hunter2"),
            ("ftp://anonymous:guest@10.0.0.1/", "guest"),
            (f"token is {JWT} ok", JWT),
            ("aws key AKIAIOSFODNN7EXAMPLE in body", "AKIAIOSFODNN7EXAMPLE"),
            ("ASIAY34FZKBOKMUTVV7A", "ASIAY34FZKBOKMUTVV7A"),
            ("ghp_" + "a1B2" * 9, "ghp_" + "a1B2" * 9),
            ("gho_" + "Zz09" * 10, "gho_" + "Zz09" * 10),
            ("github_pat_" + "11ABCDEFG0_" * 5, "github_pat_" + "11ABCDEFG0_" * 5),
        ],
    )
    def test_token_shapes_are_scrubbed_without_knowing_the_secret(
        self, text: str, secret: str
    ) -> None:
        cleaned = redact(text, NO_SECRETS)
        assert secret not in cleaned
        assert REDACTED in cleaned

    @pytest.mark.parametrize(
        "text",
        [
            "Basic authentication is offered over plain HTTP",
            "The server offers Basic authentication.",
            "schemes=['Basic credentials', 'Bearer']",
            'WWW-Authenticate: Basic realm="Router"',
            "WWW-Authenticate: Basic realm=Restricted",
            "bearer token missing",
            "the basic idea",
            "GET http://10.0.0.5:8080/index.html?page=2&sort=asc",
            "http://[fd00::1]:8443/a@b",
            "ssh-rsa host key 2048 bits; keyword=ssh keys=3 password_field_found=True",
            "nmap -sT -p 1-1024 10.0.0.0/24 --max-rate=50",
            "sha256=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "AKIA is a prefix, AKIAIOSFODNN7EXAMPLEX is too long, ghp_short is too short",
            "eyJ alone, or eyJhbGci.only-two",
            "{'keys': 3, 'keyword': 'ssh', 'public_key': 'ssh-rsa AAAA'}",
            '{"token_type": "bearer", "expires_in": 3600}',
            "password='' and password=\"\" are empty",
            "{'password': '', \"token\": \"\"}",
        ],
    )
    def test_harmless_text_is_left_alone(self, text: str) -> None:
        assert redact(text, NO_SECRETS) == text

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            # A quoted value is hidden up to its closing quote, not up to the
            # first space, "&", ";" or "#" (the rest used to be printed).
            (
                "Login(password='correct horse battery staple')",
                f"Login(password='{REDACTED}')",
            ),
            (
                "Login(password='abc#tail99', user='ola')",
                f"Login(password='{REDACTED}', user='ola')",
            ),
            ('--password="abc&tail;99 x" --verbose', f'--password="{REDACTED}" --verbose'),
            ("pwd='it\\'s \"quoted\"' n=1", f"pwd='{REDACTED}' n=1"),
            # The name can be a key of a dict repr or of JSON text.
            (
                "Cfg(settings={'password': 'hunter2'})",
                f"Cfg(settings={{'password': '{REDACTED}'}})",
            ),
            (
                "RuntimeError({'password': 'hunter2'})",
                f"RuntimeError({{'password': '{REDACTED}'}})",
            ),
            (
                '{"user": "ola", "password": "hunter2", "n": 1}',
                f'{{"user": "ola", "password": "{REDACTED}", "n": 1}}',
            ),
            ('{"apiKey":"k-98765","n":1}', f'{{"apiKey":"{REDACTED}","n":1}}'),
            ("{'Cookie': \"it's mine\", 'n': 1}", f"{{'Cookie': \"{REDACTED}\", 'n': 1}}"),
            ("{'pin': 1, 'token': 12345}", f"{{'pin': 1, 'token': {REDACTED}"),
            # A quote that is never closed (a truncated repr): the rest of the line.
            ("cut off: Login(password='correct horse", f"cut off: Login(password='{REDACTED}"),
            (
                'token="abc def\nnext line page=2',
                f'token="{REDACTED}\nnext line page=2',
            ),
        ],
    )
    def test_quoted_values_and_mapping_keys_are_scrubbed_whole(
        self, text: str, expected: str
    ) -> None:
        assert redact(text, NO_SECRETS) == expected
        assert redact(expected, NO_SECRETS) == expected  # and scrubbing again changes nothing

    @pytest.mark.parametrize(
        "value",
        [
            _Login(password="correct horse hunter2 staple"),
            _Settings(settings={"password": "hunter2"}),
            RuntimeError({"password": "hunter2"}),
            b'{"user": "ola", "password": "hunter2"}',
            [("nested", ValueError({"api_key": "hunter2 with spaces"}))],
        ],
        ids=["dataclass", "dataclass-with-dict", "exception-with-dict", "json-bytes", "nested"],
    )
    def test_credential_inside_an_object_is_scrubbed_without_being_a_known_secret(
        self, value: object
    ) -> None:
        rendered = json.dumps(redact({"v": value}, NO_SECRETS))
        assert REDACTED in rendered
        for part in ("hunter2", "horse", "staple", "spaces"):
            assert part not in rendered

    def test_harmless_query_parameters_survive_next_to_a_redacted_one(self) -> None:
        cleaned = redact("https://x.test/cb?page=2&access_token=abc123def&sort=asc", NO_SECRETS)
        assert cleaned == f"https://x.test/cb?page=2&access_token={REDACTED}&sort=asc"

    def test_redaction_is_idempotent(self) -> None:
        text = f"Authorization: Bearer {JWT} url=https://a:b@h/?token=xyz12345 pw={LOG_KEY}"
        once = redact(text, frozenset({LOG_KEY}))
        assert redact(once, frozenset({LOG_KEY})) == once


class TestRedactionNeverRaisesAndStaysCheap:
    def test_unprintable_object_is_replaced(self) -> None:
        cleaned = redact({"obj": _Hostile(), "after": f"x {LOG_KEY}"}, frozenset({LOG_KEY}))
        assert cleaned == {"obj": "<unprintable _Hostile>", "after": f"x {REDACTED}"}

    def test_value_that_cannot_be_walked_is_withheld_not_printed(self) -> None:
        assert redact({"m": _BrokenMapping(a=LOG_KEY)}, frozenset({LOG_KEY})) == REDACTION_FAILED
        processed = RedactionProcessor(frozenset({LOG_KEY}))(
            None, "info", {"event": "x", "m": _BrokenMapping(a=LOG_KEY)}
        )
        assert processed == {"event": REDACTION_FAILED}

    def test_self_referencing_and_deep_structures_are_cut_off(self) -> None:
        loop: dict[str, Any] = {"note": LOG_KEY}
        loop["self"] = loop
        deep: list[Any] = [LOG_KEY]
        for _ in range(5000):
            deep = [deep]
        cleaned = redact({"loop": loop, "deep": deep}, frozenset({LOG_KEY}))
        rendered = json.dumps(cleaned)
        assert LOG_KEY not in rendered
        assert TRUNCATED in rendered

    def test_shared_substructure_does_not_explode(self) -> None:
        # 10 references per level, 8 levels: 10^8 leaves if walked as a tree.
        node: list[Any] = [LOG_KEY]
        for _ in range(8):
            node = [node] * 10
        cleaned = redact({"dag": node}, frozenset({LOG_KEY}))
        # The amount of work is what is bounded, so that is what is measured:
        # no more values than the budget are let through. (The depth limit
        # alone would let 10^7 through.)
        assert _count_walked(cleaned) <= 100_000
        rendered = json.dumps(cleaned)
        assert LOG_KEY not in rendered
        assert TRUNCATED in rendered

    @pytest.mark.parametrize(
        "unit",
        [
            "eyJa-",
            "eyJaaaaaa.",
            "bearer ",
            "Basic \t",
            "basic aaaaaaaa-",
            "a=",
            "token=",
            "token='",
            'token="',
            "'token': '",
            '"token": "',
            "'token':",
            'token="a\\',
            "token='a\" ",
            "pwd=\"a' ",
            "%",
            "%2F",
            "+",
            "abcd1234-",
            "my+",
            "my%20secret%20",
            "://",
            "://a:",
            "ghp_",
            "github_pat_",
            "AKIA",
            "x" * 64,
            "password.",
            "=" * 8,
        ],
    )
    def test_scrubbing_is_linear_in_the_size_of_the_text(self, unit: str) -> None:
        # A quadratic pattern needs minutes for this input; a linear one a few
        # milliseconds. The bound is deliberately loose for slow CI machines.
        text = unit * (400_000 // len(unit))
        secrets = frozenset({LOG_KEY, "my secret pass phrase"})
        started = time.perf_counter()
        redact({"event": text, "nested": [text]}, secrets)
        assert time.perf_counter() - started < 10


class TestRedactingRenderer:
    def test_rendered_line_is_scrubbed_again(self) -> None:
        # Whatever a renderer or a later processor puts into the line after the
        # event was scrubbed still goes through the scrubber.
        render = RedactingRenderer(
            lambda *_: f"late {LOG_KEY} Bearer {JWT} password='two words'", frozenset({LOG_KEY})
        )
        line = render(None, "info", {})
        assert line == f"late {REDACTED} Bearer {REDACTED} password='{REDACTED}'"

    def test_json_line_is_scrubbed_without_breaking_it(self) -> None:
        # In a JSON line a double quote ends a string. A scrubber that takes it
        # for the start of a quoted value, or runs past it looking for the end
        # of one, glues two fields together.
        event = {
            "event": "password=",
            "a": f"late {LOG_KEY}",
            "b": "token='",
            "c": "it's",
            "d": f"token={JWT}",
            "e": "pwd='two words' x",
            "f": "{'password': ",
        }
        render = RedactingRenderer(
            lambda *_: json.dumps(event), frozenset({LOG_KEY}), json_lines=True
        )
        assert json.loads(render(None, "info", {})) == {
            "event": "password=",
            "a": f"late {REDACTED}",
            "b": "token='",
            "c": "it's",
            "d": f"token={REDACTED}",
            "e": f"pwd='{REDACTED}' x",
            "f": "{'password': ",
        }


@pytest.fixture
def _secret_in_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("SUSSUS_NVD_API_KEY", LOG_KEY)
    yield
    structlog.reset_defaults()  # do not leave a logger bound to the captured stderr


@pytest.mark.usefixtures("_secret_in_env")
@pytest.mark.parametrize("json_output", [False, True], ids=["console", "json"])
class TestRedactionThroughThePipeline:
    """Goes through configure_logging and reads stderr, as an operator would."""

    def test_exception_and_its_frame_locals_are_scrubbed(
        self, json_output: bool, capsys: pytest.CaptureFixture[str]
    ) -> None:
        configure_logging(json_output=json_output)
        api_key = LOG_KEY  # a frame local, exactly what a "show locals" traceback dumps
        try:
            raise RuntimeError(f"GET https://nvd.test/?apiKey={api_key} failed")
        except RuntimeError:
            structlog.get_logger().exception("sync failed")
        err = capsys.readouterr().err
        assert LOG_KEY not in err
        assert "RuntimeError" in err  # the traceback is still logged, in both modes
        assert "Traceback (most recent call last)" in err
        assert REDACTED in err
        assert "api_key =" not in err  # no dump of local variables

    def test_token_in_a_traceback_is_scrubbed_without_being_a_known_secret(
        self, json_output: bool, capsys: pytest.CaptureFixture[str]
    ) -> None:
        configure_logging(json_output=json_output)
        try:
            raise ValueError("401 for https://ola:hunter2@api.test/?token=tok-98765")
        except ValueError as exc:
            structlog.get_logger().error("sync failed", exc_info=exc)
        err = capsys.readouterr().err
        assert "ValueError" in err
        assert "hunter2" not in err
        assert "tok-98765" not in err

    @pytest.mark.parametrize(
        "value",
        [
            RuntimeError(f"bad apiKey={LOG_KEY}"),
            LOG_KEY.encode(),
            {LOG_KEY},
            (LOG_KEY, 1),
            _Config(nvd=LOG_KEY),
            {f"X-{LOG_KEY}": "v"},
            {(LOG_KEY, 2): "v"},
            [("nested", RuntimeError(LOG_KEY))],
        ],
        ids=["exception", "bytes", "set", "tuple", "dataclass", "dict-key", "tuple-key", "nested"],
    )
    def test_non_string_values_are_scrubbed(
        self, value: object, json_output: bool, capsys: pytest.CaptureFixture[str]
    ) -> None:
        configure_logging(json_output=json_output)
        structlog.get_logger().error("x", field=value)
        err = capsys.readouterr().err
        assert err.strip()  # the line was written
        assert LOG_KEY not in err
        assert REDACTED in err

    @pytest.mark.parametrize(
        "value",
        [
            _Login(password="correct horse hunter2 staple"),
            _Settings(settings={"password": "hunter2"}),
            RuntimeError({"password": "hunter2"}),
            b'{"user": "ola", "password": "hunter2"}',
        ],
        ids=["dataclass", "dataclass-with-dict", "exception-with-dict", "json-bytes"],
    )
    def test_credential_inside_an_object_is_scrubbed(
        self, value: object, json_output: bool, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # Not a known secret: only the name next to it says what it is.
        configure_logging(json_output=json_output)
        structlog.get_logger().error("x", field=value)
        err = capsys.readouterr().err
        assert REDACTED in err
        for part in ("hunter2", "horse", "staple"):
            assert part not in err

    def test_credential_field_with_a_number_or_storage_suffix_is_scrubbed(
        self, json_output: bool, capsys: pytest.CaptureFixture[str]
    ) -> None:
        configure_logging(json_output=json_output)
        structlog.get_logger().info(
            "x",
            password2="hunter2",
            private_key_pem="-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY",
            password_hash="$2b$12$abcdefghijklmnopqrstuv",
            public_key_bits=2048,
        )
        err = capsys.readouterr().err
        for part in ("hunter2", "MIIEvQIBADANBg", "$2b$12$"):
            assert part not in err
        assert "2048" in err

    def test_common_token_patterns_are_scrubbed(
        self, json_output: bool, capsys: pytest.CaptureFixture[str]
    ) -> None:
        configure_logging(json_output=json_output)
        log = structlog.get_logger("test")
        log.info("req", header=f"Authorization: Bearer {JWT}")
        log.info(f"sending Authorization: Bearer {JWT}")
        log.info("redirect", location="https://x.test/cb?access_token=s3cr3t-not-in-env&page=2")
        err = capsys.readouterr().err
        assert err.count("\n") >= 3
        assert JWT not in err
        assert "s3cr3t-not-in-env" not in err
        assert "page=2" in err  # harmless parameters survive

    def test_harmless_fields_are_printed(
        self, json_output: bool, capsys: pytest.CaptureFixture[str]
    ) -> None:
        configure_logging(json_output=json_output)
        structlog.get_logger("test").info(
            "ssh", keys=3, keyword="ssh", public_key_bits=1024, password_field_found=True
        )
        err = capsys.readouterr().err
        assert REDACTED not in err
        for shown in ("keys", "3", "keyword", "ssh", "1024", "password_field_found"):
            assert shown in err

    def test_unloggable_value_does_not_raise_or_leak(
        self, json_output: bool, capsys: pytest.CaptureFixture[str]
    ) -> None:
        configure_logging(json_output=json_output)
        structlog.get_logger("test").info("x", bad=_BrokenMapping(a=LOG_KEY), worse=_Hostile())
        err = capsys.readouterr().err
        assert REDACTION_FAILED in err
        assert LOG_KEY not in err


@pytest.mark.usefixtures("_secret_in_env")
class TestLoggingConfiguration:
    def test_json_lines_stay_valid_json(self, capsys: pytest.CaptureFixture[str]) -> None:
        # Scrubbing the rendered line must not break JSON output.
        configure_logging(json_output=True)
        log = structlog.get_logger("test")
        log.info("sync", url=URL, count=3, header=f'Bearer {JWT}"\\', quote='say "token=abc12345"')
        try:
            raise RuntimeError(f'request to "{URL}" failed')
        except RuntimeError:
            log.exception("boom")
        lines = capsys.readouterr().err.splitlines()
        assert len(lines) == 2
        first, second = (json.loads(line) for line in lines)
        assert first["count"] == 3
        assert LOG_KEY not in first["url"]
        assert "RuntimeError" in second["exception"]
        assert LOG_KEY not in second["exception"]

    @pytest.mark.parametrize(
        ("event", "note"),
        [
            ("password=", "plain"),
            ("the form posts token=", "plain"),
            ("x", "ends with pwd="),
            ("x", "cut off: Login(password='correct horse"),
            ("x", "the 'password': "),
            ("x", 'say password="'),
            ("x", "secret='"),
            ("x", "pwd='abc\\"),
            ("x", "{'token': "),
        ],
    )
    def test_json_line_stays_valid_when_text_ends_in_an_open_assignment(
        self, event: str, note: str, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # '"event": "password=", "level": ...' used to lose the comma after the
        # closing quote: the scrubber took the quote for the start of a value.
        configure_logging(json_output=True)
        structlog.get_logger("test").info(event, note=note, after="it's here", count=3)
        (line,) = capsys.readouterr().err.splitlines()
        parsed = json.loads(line)
        assert parsed["event"] == event
        assert parsed["after"] == "it's here"
        assert parsed["count"] == 3
        assert parsed["level"] == "info"
        assert "horse" not in line

    def test_credential_too_short_to_redact_is_reported(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setenv("SUSSUS_PROXY_PASSWORD", "x9Zq1")
        assert unredactable_secret_names() == ["SUSSUS_PROXY_PASSWORD"]
        configure_logging()
        err = capsys.readouterr().err
        assert "secret_too_short_to_redact" in err
        assert "SUSSUS_PROXY_PASSWORD" in err
        assert "x9Zq1" not in err

    def test_no_warning_when_every_credential_can_be_redacted(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert unredactable_secret_names({"SUSSUS_TOKEN": "", "SUSSUS_LANG": "nb"}) == []
        configure_logging()
        assert capsys.readouterr().err == ""
