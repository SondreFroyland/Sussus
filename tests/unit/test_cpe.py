from __future__ import annotations

import contextlib
import dataclasses
import time

import pytest

from sussus.discovery.cpe import (
    ANY,
    MAX_CPE_CHARS,
    NA,
    NMAP_CPE_ALIASES,
    PRODUCT_CPES,
    UPDATE_SPLIT_RULES,
    WEB_PRODUCT_NAMES,
    Cpe,
    apply_update_split,
    cpe22_uri_to_23,
    lookup_product,
    parse_cpe23,
    quote_value,
    service_cpes,
    split_version_update,
)
from sussus.discovery.models import Service
from sussus.recognition.products import PRODUCTS


def fs(vendor: str, product: str, version: str = "*", update: str = "*", part: str = "a") -> str:
    """A formatted string with the six trailing attributes left as ANY."""
    return f"cpe:2.3:{part}:{vendor}:{product}:{version}:{update}:*:*:*:*:*:*"


# --- Cpe, parse_cpe23, format ------------------------------------------------


def test_parse_reads_the_eleven_attributes_in_order() -> None:
    cpe = parse_cpe23("cpe:2.3:a:vnd:prd:1.0:u1:ed:en-us:swe:tsw:thw:oth")
    assert cpe == Cpe(
        part="a",
        vendor="vnd",
        product="prd",
        version="1.0",
        update="u1",
        edition="ed",
        language="en-us",
        sw_edition="swe",
        target_sw="tsw",
        target_hw="thw",
        other="oth",
    )


def test_openssh_example_round_trips() -> None:
    text = "cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*"
    cpe = parse_cpe23(text)
    assert (cpe.vendor, cpe.product, cpe.version, cpe.update) == ("openbsd", "openssh", "9.2", "p1")
    assert cpe.edition == ANY
    assert cpe.other == ANY
    assert cpe.format() == text
    assert str(cpe) == text


@pytest.mark.parametrize(
    "text",
    [
        "cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*",
        # NISTIR 7695 6.2.2.3 examples 1-5.
        "cpe:2.3:a:microsoft:internet_explorer:8.0.6001:beta:*:*:*:*:*:*",
        "cpe:2.3:a:microsoft:internet_explorer:8.*:sp?:*:*:*:*:*:*",
        r"cpe:2.3:a:microsoft:internet_explorer:8.\*:sp?:*:*:*:*:*:*",
        "cpe:2.3:a:hp:insight:7.4.0.1570:-:*:*:online:win2003:x64:*",
        "cpe:2.3:a:hp:openview_network_manager:7.51:*:*:*:*:linux:*:*",
        r"cpe:2.3:a:foo\\bar:big\$money_2010:*:*:*:*:special:ipod_touch:80gb:*",
        # Logical values everywhere, including the part.
        "cpe:2.3:*:*:*:*:*:*:*:*:*:*:*",
        "cpe:2.3:-:-:-:-:-:-:-:-:-:-:-",
        # Escaped colon, escaped backslash, every punctuation mark.
        r"cpe:2.3:a:foo:bar\:mumble:1.0:*:*:*:*:*:*:*",
        r"cpe:2.3:a:\!\"\#\$\%\&\'\(\)\+\,\/:x:\:\;\<\=\>\@\[\]\^\`\{\|\}\~:*:*:*:*:*:*:*",
        # Special characters in every legal position.
        "cpe:2.3:a:?:??:*soft*:?a?:??a??:*a:a*:*:*:*",
        "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*",
        "cpe:2.3:h:cisco:catalyst_2960-24tc-l:-:*:*:*:*:*:*:*",
        "cpe:2.3:a:Mixed:Case:1.0A:*:*:*:*:*:*:*",
    ],
)
def test_canonical_strings_round_trip(text: str) -> None:
    cpe = parse_cpe23(text)
    assert cpe.format() == text
    assert parse_cpe23(cpe.format()) == cpe


def test_escaped_colon_does_not_split_a_field() -> None:
    cpe = parse_cpe23(r"cpe:2.3:a:foo:bar\:mumble:1.0:*:*:*:*:*:*:*")
    assert cpe.vendor == "foo"
    assert cpe.product == r"bar\:mumble"
    assert cpe.version == "1.0"


def test_colon_after_escaped_backslash_does_split() -> None:
    # "foo\\" is foo followed by one quoted backslash; the colon after it is
    # a real delimiter.
    cpe = parse_cpe23(r"cpe:2.3:a:foo\\:bar:1.0:*:*:*:*:*:*:*")
    assert cpe.vendor == "foo\\\\"
    assert cpe.product == "bar"


@pytest.mark.parametrize(
    ("given", "canonical"),
    [
        # 6.2.3.2 add_quoting: unquoted punctuation is quoted.
        ("cpe:2.3:a:foo~bar:c++:1.0:*:*:*:*:*:*:*", r"cpe:2.3:a:foo\~bar:c\+\+:1.0:*:*:*:*:*:*:*"),
        # 6.2.2.2 process_quoted_chars: period, hyphen, underscore lose quoting.
        (r"cpe:2.3:a:foo\-bar:a\_b:8\.0:*:*:*:*:*:*:*", "cpe:2.3:a:foo-bar:a_b:8.0:*:*:*:*:*:*:*"),
    ],
)
def test_parse_canonicalises(given: str, canonical: str) -> None:
    cpe = parse_cpe23(given)
    assert cpe.format() == canonical
    assert parse_cpe23(canonical) == cpe


@pytest.mark.parametrize(
    "text",
    [
        "",
        "cpe",
        "cpe:2.3:",
        "cpe:/a:openbsd:openssh:9.2p1",
        "CPE:2.3:a:b:c:*:*:*:*:*:*:*:*",
        "cpe:2.2:a:b:c:*:*:*:*:*:*:*:*",
        " cpe:2.3:a:b:c:*:*:*:*:*:*:*:*",
        "cpe:2.3:a:b:c:*:*:*:*:*:*:*",  # ten fields
        "cpe:2.3:a:b:c:*:*:*:*:*:*:*:*:*",  # twelve fields
        "cpe:2.3:a::c:*:*:*:*:*:*:*:*",  # empty field
        "cpe:2.3:x:b:c:*:*:*:*:*:*:*:*",  # unknown part
        "cpe:2.3:A:b:c:*:*:*:*:*:*:*:*",  # part must be lower case
        "cpe:2.3:ab:b:c:*:*:*:*:*:*:*:*",
        # 6.2.3.3.3: embedded unquoted asterisk.
        "cpe:2.3:a:hp:insight_diagnostics:7.4.*.1570:*:*:*:*:*:*:*",
        "cpe:2.3:a:b:c:1?2:*:*:*:*:*:*:*",  # embedded question mark
        "cpe:2.3:a:b:c:**:*:*:*:*:*:*:*",  # repeated asterisk
        "cpe:2.3:a:b:c:*?:*:*:*:*:*:*:*",
        "cpe:2.3:a:b:c:*?1:*:*:*:*:*:*:*",  # asterisk and question mark mixed at one end
        "cpe:2.3:a:b:c:\\-:*:*:*:*:*:*:*",  # quoted hyphen on its own (5.3.2 item 6)
        "cpe:2.3:a:b:c:1\\a:*:*:*:*:*:*:*",  # escape before an alphanumeric
        "cpe:2.3:a:b:c:*:*:*:*:*:*:*:x\\",  # dangling backslash
        "cpe:2.3:a:b:c d:*:*:*:*:*:*:*:*",  # whitespace
        "cpe:2.3:a:b:c\t:*:*:*:*:*:*:*:*",
        "cpe:2.3:a:b:c\x00:*:*:*:*:*:*:*:*",  # control character
        "cpe:2.3:a:b:c\x7f:*:*:*:*:*:*:*:*",
        "cpe:2.3:a:b:caf\u00e9:*:*:*:*:*:*:*:*",  # non-ASCII
        "cpe:2.3:a:b:c\uff11:*:*:*:*:*:*:*:*",  # full-width digit is not a digit here
        "cpe:2.3:a:b:c:*:*:*:*:*:*:*:*\n",
    ],
)
def test_parse_rejects_malformed(text: str) -> None:
    with pytest.raises(ValueError):
        parse_cpe23(text)


def test_parse_rejects_overlong_input() -> None:
    longest = fs("v", "p" * (MAX_CPE_CHARS - len(fs("v", ""))))
    assert len(longest) == MAX_CPE_CHARS
    assert parse_cpe23(longest).format() == longest
    with pytest.raises(ValueError, match="longer than"):
        parse_cpe23(fs("v", "p" * MAX_CPE_CHARS))


def test_error_messages_do_not_echo_long_or_raw_hostile_text() -> None:
    with pytest.raises(ValueError) as excinfo:
        parse_cpe23("not-a-cpe\x1b[31m" + "A" * 900)
    message = str(excinfo.value)
    assert len(message) < 200
    assert "\x1b" not in message


def test_cpe_defaults_and_immutability() -> None:
    cpe = Cpe("a", "openbsd", "openssh")
    assert cpe.format() == "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"
    assert dataclasses.replace(cpe, update=NA).format() == fs("openbsd", "openssh", "*", "-")
    with pytest.raises(dataclasses.FrozenInstanceError):
        cpe.version = "1"  # type: ignore[misc]
    assert cpe == Cpe("a", "openbsd", "openssh")
    assert hash(cpe) == hash(Cpe("a", "openbsd", "openssh"))


@pytest.mark.parametrize(
    "kwargs",
    [
        {"part": "x"},
        {"part": ""},
        {"vendor": ""},
        {"vendor": "foo:bar"},  # an unquoted colon would corrupt the formatted string
        {"product": "a b"},
        {"version": r"8\.0"},  # not canonical: the period must be plain
        {"version": "1*2"},
        {"update": "\\"},
        {"other": "x" * MAX_CPE_CHARS},
    ],
)
def test_cpe_constructor_validates(kwargs: dict[str, str]) -> None:
    values = {"part": "a", "vendor": "v", "product": "p", **kwargs}
    with pytest.raises(ValueError):
        Cpe(**values)


@pytest.mark.parametrize(
    ("raw", "quoted"),
    [
        ("9.2p1", "9.2p1"),
        ("http_server", "http_server"),
        ("pure-ftpd", "pure-ftpd"),
        ("1.0+b1", r"1.0\+b1"),
        ("c++", r"c\+\+"),
        ("a:b", r"a\:b"),
        ("a\\b", r"a\\b"),
        ("8.*", r"8.\*"),  # target text is data, never a wildcard
        ("sp?", r"sp\?"),
        ("*", r"\*"),
        ("1.0~rc1", r"1.0\~rc1"),
        ("--", "--"),
    ],
)
def test_quote_value(raw: str, quoted: str) -> None:
    assert quote_value(raw) == quoted
    # The result is always a valid attribute value that survives a round trip.
    cpe = Cpe("a", "v", "p", version=quoted)
    assert parse_cpe23(cpe.format()).version == quoted


@pytest.mark.parametrize("raw", ["", "-", "a b", "a\tb", "a\x00", "caf\u00e9", "1\n", "\x7f"])
def test_quote_value_rejects_unrepresentable_text(raw: str) -> None:
    with pytest.raises(ValueError):
        quote_value(raw)


# --- cpe22_uri_to_23 ---------------------------------------------------------


@pytest.mark.parametrize(
    ("uri", "expected"),
    [
        # What Nmap reports.
        ("cpe:/a:openbsd:openssh:9.2p1", "cpe:2.3:a:openbsd:openssh:9.2p1:*:*:*:*:*:*:*"),
        ("cpe:/a:apache:http_server:2.4.49", "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"),
        ("cpe:/a:igor_sysoev:nginx:1.18.0", fs("igor_sysoev", "nginx", "1.18.0")),
        ("cpe:/o:linux:linux_kernel", "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"),
        ("cpe:/h:cisco:router", "cpe:2.3:h:cisco:router:*:*:*:*:*:*:*:*"),
        # NISTIR 7695 6.1.3.3 examples 1-5 and 7.
        (
            "cpe:/a:microsoft:internet_explorer:8.0.6001:beta",
            "cpe:2.3:a:microsoft:internet_explorer:8.0.6001:beta:*:*:*:*:*:*",
        ),
        (
            "cpe:/a:microsoft:internet_explorer:8.%2a:sp%3f",
            r"cpe:2.3:a:microsoft:internet_explorer:8.\*:sp\?:*:*:*:*:*:*",
        ),
        (
            "cpe:/a:microsoft:internet_explorer:8.%02:sp%01",
            "cpe:2.3:a:microsoft:internet_explorer:8.*:sp?:*:*:*:*:*:*",
        ),
        (
            "cpe:/a:hp:insight_diagnostics:7.4.0.1570::~~online~win2003~x64~",
            "cpe:2.3:a:hp:insight_diagnostics:7.4.0.1570:*:*:*:online:win2003:x64:*",
        ),
        (
            "cpe:/a:hp:openview_network_manager:7.51:-:~~~linux~~",
            "cpe:2.3:a:hp:openview_network_manager:7.51:-:*:*:*:linux:*:*",
        ),
        (
            "cpe:/a:foo~bar:big%7emoney_2010",
            r"cpe:2.3:a:foo\~bar:big\~money_2010:*:*:*:*:*:*:*:*",
        ),
        # Empty components are ANY, a lone hyphen is NA (6.1.2.1.1).
        ("cpe:/a:foo::bar:-", "cpe:2.3:a:foo:*:bar:-:*:*:*:*:*:*"),
        ("cpe:/a:foo:bar:", "cpe:2.3:a:foo:bar:*:*:*:*:*:*:*:*"),
        ("cpe:/a:foo:bar::::", "cpe:2.3:a:foo:bar:*:*:*:*:*:*:*:*"),
        ("cpe:/a", "cpe:2.3:a:*:*:*:*:*:*:*:*:*:*"),
        ("cpe:/", "cpe:2.3:*:*:*:*:*:*:*:*:*:*:*"),
        # All seven components: legacy edition and language keep their slots.
        ("cpe:/a:v:p:1.0:sp1:pro:en-us", "cpe:2.3:a:v:p:1.0:sp1:pro:en-us:*:*:*:*"),
        ("cpe:/a:v:p:1.0:sp1:-:-", "cpe:2.3:a:v:p:1.0:sp1:-:-:*:*:*:*"),
        # Packed edition with all five values, and with a tilde left in "other".
        ("cpe:/a:v:p:1::~ed~sw~tsw~thw~oth:fr", "cpe:2.3:a:v:p:1:*:ed:fr:sw:tsw:thw:oth"),
        ("cpe:/a:v:p:1::~-~sw~~~", "cpe:2.3:a:v:p:1:*:-:*:sw:*:*:*"),
        ("cpe:/a:v:p:1::~~~~~a~b", r"cpe:2.3:a:v:p:1:*:*:*:*:*:*:a\~b"),
        # Upper case is folded (decode() starts with to_lowercase), including
        # the upper-case hex digits Nmap writes.
        ("CPE:/A:OpenBSD:OpenSSH:9.2P1", "cpe:2.3:a:openbsd:openssh:9.2p1:*:*:*:*:*:*:*"),
        ("cpe:/a:foo:bar:1.0%2Bdfsg", r"cpe:2.3:a:foo:bar:1.0\+dfsg:*:*:*:*:*:*:*"),
        ("cpe:/a:foo:bar%3Abaz:1", r"cpe:2.3:a:foo:bar\:baz:1:*:*:*:*:*:*:*"),
        ("cpe:/a:foo%5cbar:big%24money", r"cpe:2.3:a:foo\\bar:big\$money:*:*:*:*:*:*:*:*"),
        # Special characters on their own or in a run.
        ("cpe:/a:v:p:%01", "cpe:2.3:a:v:p:?:*:*:*:*:*:*:*"),
        ("cpe:/a:v:p:%01%01x%01", "cpe:2.3:a:v:p:??x?:*:*:*:*:*:*:*"),
        ("cpe:/a:v:p:%02x%02", "cpe:2.3:a:v:p:*x*:*:*:*:*:*:*:*"),
        ("cpe:/a:v:p:--", "cpe:2.3:a:v:p:--:*:*:*:*:*:*:*"),
    ],
)
def test_uri_conversion(uri: str, expected: str) -> None:
    assert cpe22_uri_to_23(uri) == expected
    # Every result is itself a canonical formatted string.
    assert parse_cpe23(expected).format() == expected


@pytest.mark.parametrize("char", "!\"#$%&'()*+,/:;<=>?@[\\]^`{|}~")
def test_every_percent_encoded_form_of_table_6_1(char: str) -> None:
    uri = f"cpe:/a:v:p:1%{ord(char):02x}2"
    assert cpe22_uri_to_23(uri) == f"cpe:2.3:a:v:p:1\\{char}2:*:*:*:*:*:*:*"
    assert cpe22_uri_to_23(uri.upper().replace("CPE", "cpe")) == cpe22_uri_to_23(uri)


@pytest.mark.parametrize(
    "uri",
    [
        "",
        "cpe",
        "cpe:",
        "cpe:a:b:c",
        "cpe://a:b:c",
        "cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*",
        "http://example.com/",
        " cpe:/a:b:c",
        "cpe:/a:b:c\n",
        "cpe:/x:b:c",  # unknown part
        "cpe:/-:b:c",  # Figure 6-1: the part is h, o, a or empty
        "cpe:/ao:b:c",
        "cpe:/a:b:c:1:2:3:4:5",  # eight components
        "cpe:/a:foo:bar:::::",  # eight components, the last five empty
        # 6.1.3.3.6: illegal percent-encoded form.
        "cpe:/a:foo%5cbar:big%24money_2010%07:::~~special~ipod_touch~80gb~",
        # 6.1.3.3.8: special character embedded in a value.
        "cpe:/a:foo:bar:12.%02.1234",
        "cpe:/a:foo:bar:1%012",
        "cpe:/a:foo:bar:%02%02",
        "cpe:/a:foo:bar:%00",
        "cpe:/a:foo:bar:%2d",  # hyphen has no percent-encoded form in Table 6-1
        "cpe:/a:foo:bar:%2e",
        "cpe:/a:foo:bar:%41",
        "cpe:/a:foo:bar:%",
        "cpe:/a:foo:bar:%2",
        "cpe:/a:foo:bar:%zz",
        "cpe:/a:foo:bar:1%",
        # Characters Figure 6-1 does not allow unencoded.
        "cpe:/a:foo:bar:1.0+dfsg",
        "cpe:/a:foo:bar baz:1.0",
        "cpe:/a:foo:bar/baz",
        "cpe:/a:foo:bar\\baz",
        "cpe:/a:foo:bar*",
        "cpe:/a:foo:bar?",
        "cpe:/a:foo:bar\x00",
        "cpe:/a:foo:caf\u00e9",
        "cpe:/a:foo:\u0130",  # lower-casing this changes its length
        # The Kelvin sign lower-cases to an ASCII "k": it must be rejected,
        # not folded into a valid name for Docker.
        "cpe:/a:doc\u212aer:doc\u212aer:1.0",
        "cpe:/a:foo:bar:1\u212a",
        "\u212ape:/a:foo:bar",
        # A packed edition needs all five values.
        "cpe:/a:v:p:1::~ed",
        "cpe:/a:v:p:1::~",
        "cpe:/a:v:p:1::~a~b~c~d",
        "cpe:/a:v:p:1::~~bad%07~~~",
    ],
)
def test_uri_conversion_rejects_invalid(uri: str) -> None:
    assert cpe22_uri_to_23(uri) is None


def test_uri_conversion_rejects_overlong_input() -> None:
    assert cpe22_uri_to_23("cpe:/a:v:" + "p" * MAX_CPE_CHARS) is None
    assert cpe22_uri_to_23("cpe:/a:v:" + "p" * 500) == fs("v", "p" * 500)


# --- version / update split --------------------------------------------------


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("9.2p1", ("9.2", "p1")),
        ("7.4p1", ("7.4", "p1")),
        ("3.9p1", ("3.9", "p1")),
        ("6.6.1p1", ("6.6.1", "p1")),
        ("10.0p2", ("10.0", "p2")),
        ("5p12", ("5", "p12")),
        # No portable suffix: nothing to split, nothing invented.
        ("9.2", ("9.2", ANY)),
        ("*", ("*", ANY)),
        ("-", ("-", ANY)),
        # Anything the rule does not describe exactly is kept verbatim.
        ("9.2p", ("9.2p", ANY)),
        ("p1", ("p1", ANY)),
        ("9.2p1x", ("9.2p1x", ANY)),
        ("9.2_p1", ("9.2_p1", ANY)),
        ("9..2p1", ("9..2p1", ANY)),
        ("9.2p1-hpn14v15", ("9.2p1-hpn14v15", ANY)),
        (r"9.2p1\+x", (r"9.2p1\+x", ANY)),
    ],
)
def test_openssh_split(version: str, expected: tuple[str, str]) -> None:
    assert split_version_update("openbsd", "openssh", version) == expected


def test_split_applies_to_openssh_only() -> None:
    assert split_version_update("apache", "http_server", "2.4p1") == ("2.4p1", ANY)
    assert split_version_update("openbsd", "opensmtpd", "6.6p1") == ("6.6p1", ANY)
    assert split_version_update("other", "openssh", "9.2p1") == ("9.2p1", ANY)


def test_apply_update_split() -> None:
    split = apply_update_split(Cpe("a", "openbsd", "openssh", "9.2p1"))
    assert split.format() == "cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*"
    # An explicit update is never overwritten.
    explicit = Cpe("a", "openbsd", "openssh", "9.2p1", update="x")
    assert apply_update_split(explicit) is explicit
    not_applicable = Cpe("a", "openbsd", "openssh", "9.2p1", update=NA)
    assert apply_update_split(not_applicable) is not_applicable
    untouched = Cpe("a", "apache", "http_server", "2.4.49")
    assert apply_update_split(untouched) is untouched


def test_split_rules_are_well_formed() -> None:
    assert UPDATE_SPLIT_RULES, "the OpenSSH rule must exist"
    seen: set[tuple[str, str]] = set()
    for rule in UPDATE_SPLIT_RULES:
        assert {"version", "update"} <= set(rule.pattern.groupindex)
        assert rule.reason
        assert (rule.vendor, rule.product) not in seen
        seen.add((rule.vendor, rule.product))
        # The product a rule names must be a valid CPE vendor:product.
        Cpe("a", rule.vendor, rule.product)


# --- product table -----------------------------------------------------------

TASK_PRODUCT_NAMES = [
    "OpenSSH",
    "Apache httpd",
    "nginx",
    "vsftpd",
    "ProFTPD",
    "Redis key-value store",
    "MySQL",
    "MariaDB",
    "PostgreSQL DB",
    "Microsoft IIS httpd",
    "lighttpd",
    "Dovecot",
    "Postfix smtpd",
    "Exim smtpd",
    "Samba smbd",
    "Elasticsearch",
    "MongoDB",
    "Memcached",
    "ISC BIND",
    "Docker",
    "OpenSSL",
    "PHP",
    "Apache Tomcat",
    "Jetty",
    "Node.js Express",
]


@pytest.mark.parametrize("name", TASK_PRODUCT_NAMES)
def test_documented_product_names_are_mapped(name: str) -> None:
    pairs = lookup_product(name)
    assert pairs
    assert lookup_product(name.upper()) == pairs
    assert lookup_product(f"  {name.lower()}  ") == pairs


def test_product_table_is_well_formed() -> None:
    owner: dict[tuple[str, str], tuple[tuple[str, str], ...]] = {}
    for name, pairs in PRODUCT_CPES.items():
        assert name == " ".join(name.lower().split()), name
        assert pairs, name
        assert len(set(pairs)) == len(pairs), name
        for vendor, product in pairs:
            # Lower case and valid as CPE attribute values.
            assert (vendor, product) == (vendor.lower(), product.lower())
            assert Cpe("a", vendor, product).format() == fs(vendor, product)
            # A vendor:product belongs to one product only; otherwise the
            # sibling expansion in service_cpes would mix two products.
            assert owner.setdefault((vendor, product), pairs) == pairs, (vendor, product)
    distinct_products = set(PRODUCT_CPES.values())
    assert 20 <= len(distinct_products) <= 40


def test_product_table_is_read_only() -> None:
    with pytest.raises(TypeError):
        PRODUCT_CPES["evil"] = (("a", "b"),)  # type: ignore[index]
    with pytest.raises(TypeError):
        NMAP_CPE_ALIASES["a", "b"] = (("a", "b"),)  # type: ignore[index]


def test_nmap_aliases_are_well_formed() -> None:
    table_groups = set(PRODUCT_CPES.values())
    table_pairs = {pair for group in table_groups for pair in group}
    assert NMAP_CPE_ALIASES
    for (vendor, product), group in NMAP_CPE_ALIASES.items():
        assert (vendor, product) == (vendor.lower(), product.lower())
        assert Cpe("a", vendor, product).format() == fs(vendor, product)
        # An alias points at one product of the table...
        assert group in table_groups, (vendor, product)
        # ...and is Nmap's spelling only: a name that is in the table needs
        # no alias, and PRODUCT_CPES must stay limited to NVD names because
        # the phase-3 dictionary test iterates it.
        assert (vendor, product) not in table_pairs


def test_the_names_of_web_products_start_with_the_one_that_is_recognised() -> None:
    own = {product.cpe for product in PRODUCTS}
    pairs = [pair for group in WEB_PRODUCT_NAMES for pair in group]
    assert len(pairs) == len(set(pairs))
    assert {":".join(group[0]) for group in WEB_PRODUCT_NAMES} <= own
    assert not set(pairs) & {pair for group in PRODUCT_CPES.values() for pair in group}
    # What Nmap calls a program gets all its names too.
    names = service_cpes(("cpe:/a:atlassian:jira:9.0",), "", "")
    assert names[0] == fs("atlassian", "jira", "9.0")
    assert fs("atlassian", "jira_data_center", "9.0") in names


def test_nmap_aliases_are_not_returned_by_the_table_lookup() -> None:
    assert service_cpes([], "vsftpd", "2.3.4") == (
        fs("vsftpd_project", "vsftpd", "2.3.4"),
        fs("beasts", "vsftpd", "2.3.4"),
    )
    assert service_cpes([], "Dropbear sshd", "2020.81") == (
        fs("dropbear_ssh_project", "dropbear_ssh", "2020.81"),
    )


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("OpenSSH", (("openbsd", "openssh"),)),
        ("Apache httpd", (("apache", "http_server"),)),
        (
            "nginx",
            (
                ("f5", "nginx_open_source"),
                ("f5", "nginx"),
                ("nginx", "nginx"),
                ("igor_sysoev", "nginx"),
            ),
        ),
        ("Redis  key-value\tstore", (("redis", "redis"), ("redislabs", "redis"))),
        ("PostgreSQL DB", (("postgresql", "postgresql"),)),
        ("ISC BIND", (("isc", "bind"),)),
    ],
)
def test_lookup_product(name: str, expected: tuple[tuple[str, str], ...]) -> None:
    assert lookup_product(name) == expected


@pytest.mark.parametrize(
    "name",
    [
        "",
        "   ",
        "unknown product",
        # Exact names only: the Coyote connector's version is not Tomcat's.
        "Apache Tomcat/Coyote JSP engine",
        "nginx reverse proxy",
        "OpenSSH\x00",
        "open ssh",
        "Doc\u212aer",  # Kelvin sign: lower-cases to "docker"
        "\u212aginx",
        "nginx" + " " * 500,
        "x" * 10_000,
    ],
)
def test_lookup_product_unknown(name: str) -> None:
    assert lookup_product(name) == ()


# --- service_cpes ------------------------------------------------------------


def test_nmap_cpe_is_preferred_and_split() -> None:
    result = service_cpes(["cpe:/a:openbsd:openssh:9.2p1"], "OpenSSH", "9.2p1 Debian 2+deb12u3")
    assert result == ("cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*",)


def test_nmap_cpe_wins_over_the_table() -> None:
    # The product name says nginx, but Nmap's CPE is the better evidence.
    result = service_cpes(["cpe:/a:apache:http_server:2.4.49"], "nginx", "1.0")
    assert result == ("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",)


def test_operating_system_and_hardware_cpes_are_dropped() -> None:
    result = service_cpes(
        [
            "cpe:/o:linux:linux_kernel",
            "cpe:/a:apache:http_server:2.4.49",
            "cpe:/h:cisco:router",
            "cpe:/:generic:thing",
        ],
        "",
        "",
    )
    assert result == (fs("apache", "http_server", "2.4.49"),)


def test_table_is_used_when_nmap_gives_only_host_cpes() -> None:
    result = service_cpes(["cpe:/o:linux:linux_kernel"], "OpenSSH", "8.9p1")
    assert result == (fs("openbsd", "openssh", "8.9", "p1"),)


def test_table_is_used_when_nmap_cpes_are_invalid() -> None:
    result = service_cpes(["garbage", "cpe:/a:foo:bar baz", ""], "Apache httpd", "2.4.49")
    assert result == (fs("apache", "http_server", "2.4.49"),)


def test_nginx_returns_every_vendor_from_the_table() -> None:
    assert service_cpes([], "nginx", "1.18.0") == (
        fs("f5", "nginx_open_source", "1.18.0"),
        fs("f5", "nginx", "1.18.0"),
        fs("nginx", "nginx", "1.18.0"),
        fs("igor_sysoev", "nginx", "1.18.0"),
    )


def test_nginx_returns_every_vendor_from_an_nmap_cpe() -> None:
    # Nmap's own name comes first, then the other names for the same product.
    assert service_cpes(["cpe:/a:igor_sysoev:nginx:1.18.0"], "nginx", "1.18.0") == (
        fs("igor_sysoev", "nginx", "1.18.0"),
        fs("f5", "nginx_open_source", "1.18.0"),
        fs("f5", "nginx", "1.18.0"),
        fs("nginx", "nginx", "1.18.0"),
    )


def test_nmap_spelling_of_vsftpd_is_expanded_to_the_nvd_names() -> None:
    # Nmap names vsftpd "vsftpd:vsftpd", NVD "vsftpd_project:vsftpd" (and
    # "beasts:vsftpd" earlier). Without the expansion the 2.3.4 backdoor
    # (CVE-2011-2523) is never matched for a service Nmap identified.
    assert service_cpes(["cpe:/a:vsftpd:vsftpd:2.3.4"], "vsftpd", "2.3.4") == (
        fs("vsftpd", "vsftpd", "2.3.4"),
        fs("vsftpd_project", "vsftpd", "2.3.4"),
        fs("beasts", "vsftpd", "2.3.4"),
    )
    # Without a version in Nmap's CPE none is invented from the argument.
    assert service_cpes(["cpe:/a:vsftpd:vsftpd"], "vsftpd", "2.0.8 or later") == (
        fs("vsftpd", "vsftpd"),
        fs("vsftpd_project", "vsftpd"),
        fs("beasts", "vsftpd"),
    )


def test_nmap_spelling_of_dropbear_is_expanded_to_the_nvd_name() -> None:
    result = service_cpes(
        ["cpe:/a:matt_johnston:dropbear_ssh_server:2020.81", "cpe:/o:linux:linux_kernel"],
        "Dropbear sshd",
        "2020.81",
    )
    assert result == (
        fs("matt_johnston", "dropbear_ssh_server", "2020.81"),
        fs("dropbear_ssh_project", "dropbear_ssh", "2020.81"),
    )


# Every vendor:product that nmap-service-probes (Nmap master, read on
# 2026-12-02) uses in a cpe:/a: template for a product of PRODUCT_CPES, with
# a product name the table knows it by. If Nmap's name is neither in the
# table nor an alias, a service Nmap identified gets no matchable CPE.
NMAP_PROBE_CPES = [
    ("openbsd:openssh", "OpenSSH"),
    ("apache:http_server", "Apache httpd"),
    ("igor_sysoev:nginx", "nginx"),
    ("vsftpd:vsftpd", "vsftpd"),
    ("proftpd:proftpd", "ProFTPD"),
    ("pureftpd:pure-ftpd", "Pure-FTPd"),
    ("redislabs:redis", "Redis key-value store"),
    ("mysql:mysql", "MySQL"),
    ("mariadb:mariadb", "MariaDB"),
    ("postgresql:postgresql", "PostgreSQL DB"),
    ("microsoft:internet_information_services", "Microsoft IIS httpd"),
    ("lighttpd:lighttpd", "lighttpd"),
    ("dovecot:dovecot", "Dovecot imapd"),
    ("postfix:postfix", "Postfix smtpd"),
    ("exim:exim", "Exim smtpd"),
    ("samba:samba", "Samba smbd"),
    ("elasticsearch:elasticsearch", "Elasticsearch REST API"),
    ("mongodb:mongodb", "MongoDB"),
    ("memcached:memcached", "Memcached"),
    ("isc:bind", "ISC BIND"),
    ("docker:docker", "Docker"),
    ("openssl:openssl", "OpenSSL"),
    ("php:php", "PHP"),
    ("apache:tomcat", "Apache Tomcat"),
    ("eclipse:jetty", "Jetty"),
    ("mortbay:jetty", "Jetty"),
    ("nodejs:node.js", "Node.js"),
    ("squid-cache:squid", "Squid http proxy"),
    ("matt_johnston:dropbear_ssh_server", "Dropbear sshd"),
    ("haproxy:haproxy", "HAProxy"),
    ("openldap:openldap", "OpenLDAP"),
    ("sendmail:sendmail", "Sendmail"),
]


@pytest.mark.parametrize(("nmap_name", "product"), NMAP_PROBE_CPES)
def test_every_nmap_name_for_a_table_product_reaches_the_nvd_names(
    nmap_name: str, product: str
) -> None:
    nvd_names = lookup_product(product)
    assert nvd_names
    result = service_cpes([f"cpe:/a:{nmap_name}:1.2.3"], product, "1.2.3")
    vendor, _, name = nmap_name.partition(":")
    # Nmap's own name first, then every name the table has for the product.
    assert result[0] == fs(vendor, name, "1.2.3")
    assert set(result) == {fs(vendor, name, "1.2.3")} | {
        fs(nvd_vendor, nvd_name, "1.2.3") for nvd_vendor, nvd_name in nvd_names
    }


def test_sibling_that_would_exceed_the_length_cap_is_skipped() -> None:
    # 985 digits: "f5:nginx" and "nginx:nginx" still fit in MAX_CPE_CHARS,
    # the longer "igor_sysoev:nginx" does not. That used to raise ValueError.
    version = "1" * 985
    assert (
        len(fs("nginx", "nginx", version))
        <= MAX_CPE_CHARS
        < len(fs("igor_sysoev", "nginx", version))
    )
    assert service_cpes([f"cpe:/a:f5:nginx:{version}"], "", "") == (
        fs("f5", "nginx", version),
        fs("nginx", "nginx", version),
    )


@pytest.mark.parametrize(
    "nmap_name",
    sorted(
        {f"{vendor}:{product}" for group in PRODUCT_CPES.values() for vendor, product in group}
        | {f"{vendor}:{product}" for vendor, product in NMAP_CPE_ALIASES}
    ),
)
def test_service_cpes_never_raises_near_the_length_cap(nmap_name: str) -> None:
    # Every URI here is valid and at most MAX_CPE_CHARS long, so the name
    # itself may fit while a sibling with a longer vendor does not.
    prefix = f"cpe:/a:{nmap_name}:"
    longest = MAX_CPE_CHARS - len(prefix)
    for length in range(longest - 60, longest + 1):
        # The second form also exercises the OpenSSH version/update split.
        for version in ("1" * length, "1" * (length - 2) + "p1"):
            for item in service_cpes([prefix + version], "", ""):
                assert len(item) <= MAX_CPE_CHARS
                assert parse_cpe23(item).format() == item


@pytest.mark.parametrize(
    "uri",
    [
        # Vendor or product missing (ANY) or NA: matches every application.
        "cpe:/a",
        "cpe:/a:",
        "cpe:/a::openssh:9.2p1",
        "cpe:/a:openbsd::9.2p1",
        "cpe:/a:openbsd",
        "cpe:/a:-:-",
        "cpe:/a:-:openssh:9.2p1",
        "cpe:/a:openbsd:-:9.2p1",
        # Unquoted wildcards ("%02" is "*", "%01" is "?") in any attribute.
        "cpe:/a:%02:%02:1",
        "cpe:/a:%01:openssh:1",
        "cpe:/a:apache:http_server:2%02",
        "cpe:/a:apache:http_server:%012",
        "cpe:/a:apache:%02http_server:2.4.49",
        "cpe:/a:%01pache:http_server:2.4.49",
        "cpe:/a:apache:http_server:2.4.49:2%02",
        "cpe:/a:apache:http_server:2.4.49:%01",
        "cpe:/a:apache:http_server:2.4.49::~~~linu%02~~",
        "cpe:/a:apache:http_server:2.4.49:::e%01",
    ],
)
def test_nmap_cpe_that_is_a_pattern_is_dropped_and_the_table_is_used(uri: str) -> None:
    assert service_cpes([uri], "OpenSSH", "9.2p1") == (fs("openbsd", "openssh", "9.2", "p1"),)
    assert service_cpes([uri], "unknown product", "1.0") == ()
    # Next to a concrete CPE only the pattern is dropped.
    assert service_cpes([uri, "cpe:/a:php:php:8.1.2"], "OpenSSH", "9.2p1") == (
        fs("php", "php", "8.1.2"),
    )


def test_quoted_wildcard_characters_are_text_and_are_kept() -> None:
    # "%2a" and "%3f" are a literal asterisk and question mark, not wildcards.
    assert service_cpes(["cpe:/a:foo:bar:8.%2a:sp%3f"], "", "") == (
        r"cpe:2.3:a:foo:bar:8.\*:sp\?:*:*:*:*:*:*",
    )
    # A version or update that is NA or left out says nothing about which
    # product it is; the name is still concrete. "%02" as a whole value is
    # the formatted string "*", which is ANY, the same as leaving it out.
    assert service_cpes(["cpe:/a:foo:bar:-:-"], "", "") == (fs("foo", "bar", "-", "-"),)
    assert service_cpes(["cpe:/a:foo:bar:1.0:%02"], "", "") == (fs("foo", "bar", "1.0"),)
    assert service_cpes(["cpe:/a:foo:bar::"], "", "") == (fs("foo", "bar"),)


def test_several_application_cpes_are_all_kept_in_order() -> None:
    result = service_cpes(
        ["cpe:/a:apache:http_server:2.4.49", "cpe:/a:openssl:openssl:1.1.1k", "cpe:/a:php:php"],
        "Apache httpd",
        "2.4.49",
    )
    assert result == (
        fs("apache", "http_server", "2.4.49"),
        fs("openssl", "openssl", "1.1.1k"),
        # The service version belongs to Apache; it is not copied to PHP.
        fs("php", "php"),
    )


def test_duplicates_are_removed_preserving_order() -> None:
    result = service_cpes(
        [
            "cpe:/a:mysql:mysql:8.0.30",
            "cpe:/a:oracle:mysql:8.0.30",
            "cpe:/a:MySQL:MySQL:8.0.30",
            "cpe:/a:mysql:mysql:8.0.30::",
        ],
        "MySQL",
        "8.0.30",
    )
    assert result == (
        fs("mysql", "mysql", "8.0.30"),
        fs("oracle", "mysql_server", "8.0.30"),
        fs("oracle", "mysql", "8.0.30"),
    )


@pytest.mark.parametrize("version", ["", "   ", "\t\n"])
def test_empty_version_gives_any(version: str) -> None:
    assert service_cpes([], "Apache httpd", version) == (
        "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
    )


@pytest.mark.parametrize(
    ("product", "version", "expected"),
    [
        ("OpenSSH", "9.2p1", fs("openbsd", "openssh", "9.2", "p1")),
        ("openssh", "9.2P1", fs("openbsd", "openssh", "9.2", "p1")),
        ("OpenSSH", "9.2", fs("openbsd", "openssh", "9.2")),
        ("OpenSSH", "  7.4p1\t\n", fs("openbsd", "openssh", "7.4", "p1")),
        ("OpenSSH", "for_Windows_8.1", fs("openbsd", "openssh", "for_windows_8.1")),
        ("Apache httpd", "2.4.49", fs("apache", "http_server", "2.4.49")),
        ("APACHE HTTPD", "2.4.49", fs("apache", "http_server", "2.4.49")),
        ("vsftpd", "3.0.3", fs("vsftpd_project", "vsftpd", "3.0.3")),
        # Whitespace inside means a description or a range, not a version:
        # no part of it is picked out.
        ("OpenSSH", "8.9p1 Ubuntu 3ubuntu0.6", fs("openbsd", "openssh")),
        ("PostgreSQL DB", "9.6.0 - 9.6.24", fs("postgresql", "postgresql")),
        ("vsftpd", "2.0.8 or later", fs("vsftpd_project", "vsftpd")),
        ("Samba smbd", "3.X - 4.X", fs("samba", "samba")),
        # Nmap's placeholder for an undetermined component is not a version.
        # The Exim, Apache, IIS and OpenLDAP values are in nmap-service-probes.
        ("Samba smbd", "4.X", fs("samba", "samba")),
        ("Exim smtpd", "4.X", fs("exim", "exim")),
        ("Apache httpd", "2.0.X", fs("apache", "http_server")),
        ("Microsoft IIS httpd", "3.X", fs("microsoft", "internet_information_services")),
        ("OpenLDAP", "2.4.X", fs("openldap", "openldap")),
        ("MySQL", "5.x", fs("oracle", "mysql_server")),
        ("ProFTPD", "6.x|7.x", fs("proftpd", "proftpd")),
        ("ProFTPD", "1.x.3", fs("proftpd", "proftpd")),
        ("ProFTPD", "x.1", fs("proftpd", "proftpd")),
        # An "x" that is part of a longer component is ordinary version text.
        ("ProFTPD", "1.3.5x", fs("proftpd", "proftpd", "1.3.5x")),
        ("ProFTPD", "1.3.x86", fs("proftpd", "proftpd", "1.3.x86")),
        ("ProFTPD", "1.3.5-x", fs("proftpd", "proftpd", "1.3.5-x")),
        # Kept verbatim: no trimming of distribution suffixes, only quoting.
        (
            "MariaDB",
            "10.3.27-MariaDB-0+deb10u1",
            fs("mariadb", "mariadb", r"10.3.27-mariadb-0\+deb10u1"),
        ),
        ("PHP", "8.1.2-1ubuntu2.14", fs("php", "php", "8.1.2-1ubuntu2.14")),
        ("ProFTPD", "1.3.5*", fs("proftpd", "proftpd", r"1.3.5\*")),
        ("ProFTPD", "1.3.5:x", fs("proftpd", "proftpd", r"1.3.5\:x")),
        # No digit, or not representable: the version is unknown, not invented.
        ("ProFTPD", "unknown", fs("proftpd", "proftpd")),
        ("ProFTPD", "-", fs("proftpd", "proftpd")),
        ("ProFTPD", "*", fs("proftpd", "proftpd")),
        ("ProFTPD", "for Windows 7", fs("proftpd", "proftpd")),
        ("ProFTPD", "1.3\x005", fs("proftpd", "proftpd")),
        ("ProFTPD", "1.3.5\u00e9", fs("proftpd", "proftpd")),
        ("ProFTPD", "\uff11.\uff13", fs("proftpd", "proftpd")),
        # The Kelvin sign lower-cases to "k"; "9.2k1" was never sent.
        ("OpenSSH", "9.2\u212a1", fs("openbsd", "openssh")),
        ("ProFTPD", "1.3.5\u212a", fs("proftpd", "proftpd")),
        ("ProFTPD", "1." + "9" * 500, fs("proftpd", "proftpd")),
    ],
)
def test_table_fallback_versions(product: str, version: str, expected: str) -> None:
    result = service_cpes([], product, version)
    assert result[0] == expected
    for text in result:
        assert parse_cpe23(text).format() == text
        assert text == text.lower()


@pytest.mark.parametrize(
    ("product", "version"),
    [("", ""), ("", "1.0"), ("unknown product", "1.0"), ("Apache Tomcat/Coyote JSP engine", "1.1")],
)
def test_unknown_product_gives_nothing(product: str, version: str) -> None:
    assert service_cpes([], product, version) == ()
    assert service_cpes(["cpe:/o:linux:linux_kernel"], product, version) == ()


def test_non_ascii_is_rejected_not_folded_to_ascii() -> None:
    # str.lower() turns the Kelvin sign (U+212A) into "k".
    assert service_cpes([], "Doc\u212aer", "20.10.7") == ()
    assert service_cpes(["cpe:/a:doc\u212aer:doc\u212aer:1.0"], "", "") == ()
    assert service_cpes([], "OpenSSH", "9.2\u212a1") == (fs("openbsd", "openssh"),)


def test_every_table_entry_produces_valid_cpes() -> None:
    for name in PRODUCT_CPES:
        result = service_cpes([], name, "1.2.3")
        assert len(result) == len(PRODUCT_CPES[name])
        for text in result:
            cpe = parse_cpe23(text)
            assert cpe.part == "a"
            assert cpe.version == "1.2.3"
            assert cpe.format() == text


def test_result_is_a_tuple_usable_as_service_cpe23() -> None:
    cpes = service_cpes(["cpe:/a:openbsd:openssh:9.2p1"], "OpenSSH", "9.2p1")
    service = Service(port=22, name="ssh", product="OpenSSH", version="9.2p1", cpe23=cpes)
    assert service.cpe23 == ("cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*",)


# --- hostile input -----------------------------------------------------------

HOSTILE = [
    "A" * 1_000_000,
    ":" * 100_000,
    "cpe:/" + ":" * 100_000,
    "cpe:/a:" + "a:" * 50_000,
    "cpe:/a:v:p:" + "%" * 100_000,
    "cpe:/a:v:p:" + "%01" * 300,
    "cpe:/a:v:p:1::" + "~" * 100_000,
    "cpe:2.3:" + ":" * 100_000,
    "cpe:2.3:a:" + "\\" * 100_001,
    "cpe:2.3:a:" + "\\:" * 400,
    "cpe:2.3:a:" + "?" * 900 + ":p:*:*:*:*:*:*:*:*",
    "cpe:2.3:a:" + "*" * 900,
    "cpe:2.3:a:" + "a*" * 400,
    "9" * 500 + "." * 500 + "p" + "9" * 500,
    ("9." * 60) + "9p",
    "\x00" * 10_000,
    "".join(chr(code) for code in range(0x20)) * 100,
    "\x1b[2J\x1b[H\r\n" * 1000,
    "\u202e\u0000\ufeff\ud7ff" * 1000,
    "\U0001f600" * 1000,
    " " * 100_000,
    "\n".join(["cpe:/a:openbsd:openssh:9.2p1"] * 1000),
    "%" * 100_000,
    "~" * 100_000,
    # Valid names just under the cap whose siblings have longer vendors.
    "cpe:/a:f5:nginx:" + "1" * 985,
    "cpe:/a:docker:docker:" + "1" * 990,
    "cpe:/a:%02:%02:" + "1" * 900,
    "Doc\u212aer",
]


def test_hostile_input_neither_hangs_nor_crashes() -> None:
    started = time.process_time()
    for text in HOSTILE:
        with contextlib.suppress(ValueError):
            parse_cpe23(text).format()
        cpe22_uri_to_23(text)
        lookup_product(text)
        split_version_update("openbsd", "openssh", text)
        split_version_update(text, text, text)
        with contextlib.suppress(ValueError):
            quote_value(text)
        for result in (
            service_cpes([text], text, text),
            service_cpes([], "OpenSSH", text),
            service_cpes([text] * 50, "nginx", text),
            service_cpes(text, "OpenSSH", "9.2p1") if len(text) < 2000 else (),
        ):
            for item in result:
                assert parse_cpe23(item).format() == item
    # Generous: the whole set takes well under a second when every scan is
    # linear. A quadratic or backtracking path would blow far past this.
    assert time.process_time() - started < 10


def test_hostile_strings_never_reach_the_output() -> None:
    assert service_cpes(["cpe:/a:v:p:1\x00"], "OpenSSH\x00", "9.2p1") == ()
    assert service_cpes([], "OpenSSH", "9.2p1\x00") == (fs("openbsd", "openssh"),)
    assert service_cpes([], "OpenSSH", "\x1b[31m9.2p1") == (fs("openbsd", "openssh"),)
    assert service_cpes([], "OpenSSH", "9.2p1:evil:*") == (
        fs("openbsd", "openssh", r"9.2p1\:evil\:\*"),
    )


def test_the_number_of_nmap_cpes_considered_is_capped() -> None:
    uris = [f"cpe:/a:vendor:product{index}:1.0" for index in range(500)]
    assert len(service_cpes(uris, "", "")) == 32


def test_openssh_split_regex_is_linear_on_adversarial_input() -> None:
    # Called directly: service_cpes would cap the length before the regex.
    adversarial = "1." * 200_000 + "x"
    started = time.process_time()
    assert split_version_update("openbsd", "openssh", adversarial) == (adversarial, ANY)
    assert time.process_time() - started < 5
