from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

from sussus.engagement.confirm import AuthorizationNotConfirmedError, confirm_authorization
from sussus.engagement.models import EngagementError, load_engagement, parse_engagement
from sussus.engagement.web import WebConfig, WebTarget
from sussus.scope.addresses import count_public, normalize_ip
from sussus.scope.targets import HostnameTarget, NetworkTarget, RangeTarget, parse_target
from tests.helpers import engagement_dict, load

EXAMPLE = Path(__file__).parents[2] / "examples" / "engagement.example.yaml"


def parse(data: Any) -> None:
    parse_engagement(yaml.safe_dump(data).encode(), Path("e.yaml"))


def test_example_file_is_valid() -> None:
    loaded = load_engagement(EXAMPLE)
    assert loaded.engagement.info.id == "ACME-2026-014"
    assert len(loaded.sha256) == 64
    assert "ACME-2026-014" in loaded.engagement.user_agent
    assert "security@example.org" in loaded.engagement.user_agent


def _engagement_head() -> str:
    return yaml.safe_dump({"engagement": engagement_dict(["10.20.0.0/24"])["engagement"]})


DUPLICATE_EXCLUDE = (
    "scope:\n"
    "  include: [10.20.0.0/24]\n"
    "  exclude: [10.20.0.1]          # core router: do not touch\n"
    "  allow_public: false\n"
    "  exclude: [10.20.0.200-10.20.0.210]\n"
)
DUPLICATE_SCOPE = (
    "scope:\n"
    "  include: [10.20.0.0/24]\n"
    "  exclude: [10.20.0.1]\n"
    "limits: {global_rps: 50}\n"
    "scope: {include: [10.20.0.0/16]}\n"
)
DUPLICATE_LIMIT = (
    "scope: {include: [10.20.0.0/24]}\nlimits:\n  per_host_rps: 1\n  per_host_rps: 100\n"
)
DUPLICATE_IN_FLOW_MAPPING = "scope: {include: [10.20.0.0/24], exclude: [10.20.0.1], exclude: []}\n"
MERGE_KEY = "scope:\n  <<: {exclude: [10.20.0.1]}\n  include: [10.20.0.0/24]\n  exclude: []\n"
MERGE_KEY_VIA_ANCHOR = (
    "defaults: &defaults {exclude: [10.20.0.1]}\n"
    "scope:\n  <<: *defaults\n  include: [10.20.0.0/24]\n"
)


@pytest.mark.parametrize(
    ("tail", "message"),
    [
        (DUPLICATE_EXCLUDE, "duplicate key 'exclude'"),
        (DUPLICATE_SCOPE, "duplicate key 'scope'"),
        (DUPLICATE_LIMIT, "duplicate key 'per_host_rps'"),
        (DUPLICATE_IN_FLOW_MAPPING, "duplicate key 'exclude'"),
        (MERGE_KEY, "merge keys"),
        (MERGE_KEY_VIA_ANCHOR, "merge keys"),
    ],
)
def test_duplicate_or_merge_keys_are_rejected(tail: str, message: str) -> None:
    # yaml.safe_load keeps the last of two equal keys, which silently dropped
    # an earlier scope.exclude (or a whole scope block).
    with pytest.raises(EngagementError, match=message):
        parse_engagement((_engagement_head() + tail).encode(), Path("e.yaml"))


def test_duplicate_top_level_engagement_block_is_rejected() -> None:
    text = _engagement_head() + "scope: {include: [10.20.0.0/24]}\n" + _engagement_head()
    with pytest.raises(EngagementError, match="duplicate key 'engagement'"):
        parse_engagement(text.encode(), Path("e.yaml"))


def test_example_file_keeps_both_exclusions() -> None:
    loaded = load_engagement(EXAMPLE)
    assert [t.raw for t in loaded.engagement.scope.exclude] == [
        "10.20.0.1",
        "10.20.0.200-10.20.0.210",
    ]


def test_loader_still_constructs_no_python_objects() -> None:
    text = _engagement_head() + "scope: !!python/object/apply:os.getcwd []\n"
    with pytest.raises(EngagementError, match="not valid YAML"):
        parse_engagement(text.encode(), Path("e.yaml"))


def test_missing_file() -> None:
    with pytest.raises(EngagementError, match="cannot read"):
        load_engagement(Path("does-not-exist.yaml"))


@pytest.mark.parametrize("raw", [b"", b"- a\n- b\n", b"just a string", b"a: [unclosed"])
def test_not_a_mapping_or_not_yaml(raw: bytes) -> None:
    with pytest.raises(EngagementError):
        parse_engagement(raw, Path("e.yaml"))


@pytest.mark.parametrize(
    "path",
    [
        ("engagement", "authorized_by"),
        ("engagement", "agreement_ref"),
        ("engagement", "window"),
        ("engagement", "operator_contact"),
        ("scope",),
    ],
)
def test_required_fields(path: tuple[str, ...]) -> None:
    data = engagement_dict(["10.0.0.0/24"])
    node = data
    for key in path[:-1]:
        node = node[key]
    del node[path[-1]]
    with pytest.raises(EngagementError, match=path[-1]):
        parse(data)


@pytest.mark.parametrize(
    "path",
    [
        ("engagement", "authorized_by", "name"),
        ("engagement", "authorized_by", "contact"),
        ("engagement", "agreement_ref"),
        ("engagement", "client"),
    ],
)
def test_blank_authorisation_fields_name_nobody(path: tuple[str, ...]) -> None:
    data = engagement_dict(["10.0.0.0/24"])
    node = data
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = "  	 "
    with pytest.raises(EngagementError, match=path[-1]):
        parse(data)


def test_unknown_keys_are_rejected() -> None:
    data = engagement_dict(["10.0.0.0/24"])
    data["scope"]["inlcude"] = ["10.9.0.0/24"]  # typo must not be silently ignored
    with pytest.raises(EngagementError, match="inlcude"):
        parse(data)


def test_empty_include() -> None:
    with pytest.raises(EngagementError):
        load([])


def test_window_must_be_ordered_and_timezone_aware() -> None:
    data = engagement_dict(["10.0.0.0/24"])
    data["engagement"]["window"] = {
        "start": "2026-12-06T06:00:00+00:00",
        "end": "2026-12-05T18:00:00+00:00",
    }
    with pytest.raises(EngagementError, match="after"):
        parse(data)
    data["engagement"]["window"] = {"start": "2026-12-05T18:00:00", "end": "2026-12-06T06:00:00"}
    with pytest.raises(EngagementError):
        parse(data)


class TestWindowValues:
    """window.start and window.end are ISO 8601 text with an explicit offset."""

    EXPECTED = datetime(2026, 12, 5, 17, 0, tzinfo=UTC)

    @staticmethod
    def raw(start: str, end: str = '"2026-12-06T06:00:00+00:00"') -> bytes:
        # The value is spliced into the YAML text so that it reaches the
        # loader exactly as an operator would type it (quoted or not).
        data = engagement_dict(["10.0.0.0/24"])
        data["engagement"]["window"] = {"start": "START", "end": "END"}
        return yaml.safe_dump(data).replace("START", start).replace("END", end).encode()

    @pytest.mark.parametrize(
        "literal",
        [
            "20261205",  # compact date: pydantic read it as a Unix timestamp in 1970
            "1765000000",
            '"1765000000"',
            "1765000000000",
            "1.5",
            "2026-12-05",
            '"2026-12-05"',
            "2026-12-05T18:00:00",  # no offset
            '"2026-12-05T18:00:00"',
            '"2026-12-05 18:00:00+01:00"',  # space instead of T
            '"2026-12-05T18+01:00"',
            '"20261205T180000+0100"',
            '"2026-12-05T18:00:00+0100"',
            '"2026-12-05T18:00:00 +01:00"',
            '"2026-13-05T18:00:00+01:00"',
            '"2026-12-05T25:00:00+01:00"',
            '"2026-12-05T18:00:00+01:00 or so"',
            "!!timestamp 2026-12-05T18:00:00+01:00",
            "null",
            "true",
            "[2026, 12, 5]",
        ],
    )
    def test_anything_else_is_rejected(self, literal: str) -> None:
        with pytest.raises(EngagementError, match=r"engagement\.window\.start"):
            parse_engagement(self.raw(literal), Path("e.yaml"))
        with pytest.raises(EngagementError, match=r"engagement\.window\.end"):
            parse_engagement(self.raw('"2026-12-01T00:00:00Z"', literal), Path("e.yaml"))

    def test_number_is_not_read_as_a_unix_timestamp(self) -> None:
        with pytest.raises(EngagementError, match="ISO 8601 string") as excinfo:
            parse_engagement(self.raw("20261205"), Path("e.yaml"))
        assert "1970" not in str(excinfo.value)

    @pytest.mark.parametrize(
        "literal",
        [
            '"2026-12-05T18:00:00+01:00"',
            "2026-12-05T18:00:00+01:00",  # unquoted: still text, judged by the same rule
            '"2026-12-05T18:00+01:00"',
            '"2026-12-05T17:00:00Z"',
            '"2026-12-05T17:00:00.000000+00:00"',
            "2026-12-05T12:00:00-05:00",
        ],
    )
    def test_iso_8601_with_offset_is_accepted(self, literal: str) -> None:
        loaded = parse_engagement(self.raw(literal), Path("e.yaml"))
        window = loaded.engagement.info.window
        assert window.start == self.EXPECTED
        assert window.start.utcoffset() is not None
        assert window.state(self.EXPECTED) == "open"


def test_operator_contact_must_be_header_safe() -> None:
    data = engagement_dict(["10.0.0.0/24"])
    data["engagement"]["operator_contact"] = "a@b.test\r\nX-Injected: 1"
    with pytest.raises(EngagementError):
        parse(data)


class TestPublicAddresses:
    def test_public_requires_allow_public(self) -> None:
        with pytest.raises(EngagementError, match="allow_public"):
            load(["203.0.113.10"])
        assert load(["203.0.113.10"], allow_public=True).engagement.scope.has_public

    def test_private_scope_is_not_public(self) -> None:
        assert not load(["10.0.0.0/8", "192.168.1.0/24", "fd00::/8"]).engagement.scope.has_public

    def test_range_straddling_private_boundary_counts_as_public(self) -> None:
        with pytest.raises(EngagementError, match="public"):
            load(["10.255.255.250-11.0.0.5"])
        with pytest.raises(EngagementError, match="public"):
            load(["172.0.0.0/8"])

    def test_large_public_range_needs_second_flag(self) -> None:
        with pytest.raises(EngagementError, match="larger than /24"):
            load(["203.0.0.0/16"], allow_public=True)
        load(["203.0.0.0/16"], allow_public=True, allow_large_public_ranges=True)
        load(["203.0.113.0/24"], allow_public=True)

    @pytest.mark.parametrize(
        ("entry", "prefix"),
        [
            ("8.8.8.0/23", 24),
            ("8.8.8.0-8.8.9.0", 24),  # 257 addresses
            ("8.8.9.0-8.8.10.255", 24),  # unaligned: summarises into two /24
            ("8.8.8.1-8.8.11.254", 24),  # 1022 addresses in blocks of /24 and smaller
            ("8.8.0.128-8.8.2.127", 24),
            ("2001:db8::/119", 120),
            ("2001:db8::1-2001:db8::1fe", 120),
        ],
    )
    def test_public_range_limit_counts_addresses_not_blocks(self, entry: str, prefix: int) -> None:
        # The limit used to look at each summarised block, so an unaligned
        # range of any size passed.
        with pytest.raises(EngagementError, match=f"larger than /{prefix}"):
            load([entry], allow_public=True)
        load([entry], allow_public=True, allow_large_public_ranges=True)

    @pytest.mark.parametrize(
        "entry",
        [
            "8.8.8.0/24",
            "8.8.8.0-8.8.8.255",
            "8.8.8.128-8.8.9.127",  # 256 addresses across a /24 boundary
            "2001:db8::/120",
            "2001:db8::80-2001:db8::17f",
        ],
    )
    def test_256_public_addresses_fit_without_the_second_flag(self, entry: str) -> None:
        assert load([entry], allow_public=True).engagement.scope.has_public

    def test_only_the_public_part_of_an_entry_is_counted(self) -> None:
        # 256 private + 6 public addresses: public, but not a large public range.
        entry = "10.255.255.0-11.0.0.5"
        with pytest.raises(EngagementError, match="allow_public"):
            load([entry])
        assert load([entry], allow_public=True).engagement.scope.has_public
        with pytest.raises(EngagementError, match="larger than /24"):
            load(["10.255.255.0-11.0.1.0"], allow_public=True)  # 257 public

    @pytest.mark.parametrize(
        ("first", "last", "expected"),
        [
            ("8.8.8.0", "8.8.8.255", 256),
            ("10.0.0.0", "10.255.255.255", 0),
            ("10.255.255.250", "11.0.0.5", 6),
            ("169.254.0.0", "169.254.255.255", 0),  # metadata inside is not counted twice
            ("169.253.255.255", "169.255.0.0", 2),
            ("fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 0),
            ("fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe00::", 2),
            ("fe80::", "fe80::ff", 0),
            ("2001:db8::", "2001:db8::ff", 256),
            (
                "0.0.0.0",
                "255.255.255.255",
                2**32 - (3 * 2**24 + 2 * 2**28 + 2**20 + 2 * 2**16),
            ),
        ],
    )
    def test_count_public(self, first: str, last: str, expected: int) -> None:
        assert count_public(normalize_ip(first), normalize_ip(last)) == expected

    @pytest.mark.parametrize("entry", ["0.0.0.0/0", "224.0.0.0/24", "::/0", "ff02::1"])
    def test_forbidden_ranges_can_never_be_listed(self, entry: str) -> None:
        with pytest.raises(EngagementError, match="never"):
            load([entry], allow_public=True, allow_large_public_ranges=True)

    def test_range_touching_a_forbidden_block_is_refused(self) -> None:
        with pytest.raises(EngagementError, match="never"):
            load(["223.255.255.250-224.0.0.5"], allow_public=True)


class TestTargetParsing:
    def test_forms(self) -> None:
        assert isinstance(parse_target("10.0.0.5"), NetworkTarget)
        assert isinstance(parse_target("10.0.0.0/24"), NetworkTarget)
        assert isinstance(parse_target("fd00::/64"), NetworkTarget)
        assert isinstance(parse_target("10.0.0.1 - 10.0.0.9"), RangeTarget)
        host = parse_target("My-Host.Example.COM.")
        assert isinstance(host, HostnameTarget)
        assert host.name == "my-host.example.com"

    @pytest.mark.parametrize(
        "raw",
        [
            "",
            "10.0.0.5/24",  # host bits set: ambiguous
            "10.0.0.9-10.0.0.1",  # reversed
            "10.0.0.1-fd00::1",  # mixed versions
            "10.0.0",  # truncated IP, not a hostname
            "10.0.0.256",
            "fe80::1%eth0",
            "::ffff:10.0.0.1",
            "http://example.com",
            "*.example.com",
            "exa mple.com",
            "-bad.example.com",
        ],
    )
    def test_rejected(self, raw: str) -> None:
        with pytest.raises(ValueError):
            parse_target(raw)

    @pytest.mark.parametrize(
        "raw",
        [
            "10.20.0.200-210",  # Nmap shorthand range
            "10.20.0.1-10",
            "10.20.0.1-5",
            "192.168.1.1-254",
            "10.20.1-2.200-210",
            "1-2",
            "10.20.0.5O",  # letter O instead of zero
            "10.20.0.x",
            "10.20.0.l",  # letter l instead of one
            "10.20.0.1-10.20.0.2O",
            "10.20.0.1-10.20.0.l",
            "1O.20.0.1-5",
            "10.20.0.0x5",  # inet_aton notation
            "0x0a140001",
            "10.20.0.1.nip.io",  # an address in disguise: list the address
        ],
    )
    def test_address_lookalikes_are_not_hostnames(self, raw: str) -> None:
        # Read as hostnames they matched no address, so an exclusion written
        # this way excluded nothing.
        with pytest.raises(ValueError, match="looks like a malformed IP address"):
            parse_target(raw)
        with pytest.raises(EngagementError, match=r"scope\.include\.1"):
            load(["10.20.0.0/24", raw])
        with pytest.raises(EngagementError, match=r"scope\.exclude\.0"):
            load(["10.20.0.0/24"], [raw])

    @pytest.mark.parametrize(
        "raw",
        [
            "db01",
            "web01",
            "srv-1.lab.test",
            "db-2.lab.test",
            "163.com",
            "3com.example",
            "1.example.com",
            "my-host.example.com",
            "intranet.acme.example",
            "xn--bcher-kva.example",
        ],
    )
    def test_real_hostnames_are_still_accepted(self, raw: str) -> None:
        target = parse_target(raw)
        assert isinstance(target, HostnameTarget)
        assert target.name == raw

    @pytest.mark.parametrize(
        "raw",
        [
            "straße.acme.example",  # IDNA 2003 says strasse, IDNA 2008 says xn--strae-oqa
            "bücher.example",
            "ΣΑΣ.example",
            "10.20.0.1\u201320",  # en dash pasted from a document
            "\uff11\uff10.20.0.1",  # full-width digits
        ],
    )
    def test_non_ascii_entries_are_rejected(self, raw: str) -> None:
        with pytest.raises(ValueError, match="non-ASCII"):
            parse_target(raw)
        with pytest.raises(EngagementError, match=r"A-label \(xn--"):
            load(["10.20.0.0/24", raw])

    def test_a_label_is_taken_as_written(self) -> None:
        target = parse_target("XN--Strae-OQA.acme.example.")
        assert isinstance(target, HostnameTarget)
        assert target.name == "xn--strae-oqa.acme.example"

    @pytest.mark.parametrize(
        "raw", ["a\n.example", "www.lab\n.test", "a\x1fb.example", "a\tb.test"]
    )
    def test_control_characters_inside_a_name_are_rejected(self, raw: str) -> None:
        with pytest.raises(ValueError):
            parse_target(raw)

    def test_hostname_in_exclude_is_rejected(self) -> None:
        with pytest.raises(EngagementError, match=r"scope\.exclude\.0.*is a hostname"):
            load(["10.20.0.0/29"], ["fragile-db.lab.test", "10.20.0.1"])

    def test_non_string_entry(self) -> None:
        data = engagement_dict(["10.0.0.0/24"])
        data["scope"]["include"] = [12345]
        with pytest.raises(EngagementError, match="strings"):
            parse(data)


class TestConfirmation:
    def test_flag_must_match_engagement_id(self) -> None:
        eng = load(["10.0.0.0/24"]).engagement
        assert confirm_authorization(eng, supplied="LAB-2026-001", prompt=None) == "flag"
        with pytest.raises(AuthorizationNotConfirmedError):
            confirm_authorization(eng, supplied="yes", prompt=None)

    def test_interactive(self) -> None:
        eng = load(["203.0.113.10"], allow_public=True).engagement
        prompts: list[str] = []

        def answer(text: str) -> str:
            prompts.append(text)
            return " LAB-2026-001 "

        assert confirm_authorization(eng, supplied=None, prompt=answer) == "interactive"
        assert "PUBLIC" in prompts[0]
        with pytest.raises(AuthorizationNotConfirmedError):
            confirm_authorization(eng, supplied=None, prompt=lambda _: "y")

    def test_non_interactive_without_flag_refuses(self) -> None:
        eng = load(["10.0.0.0/24"]).engagement
        with pytest.raises(AuthorizationNotConfirmedError):
            confirm_authorization(eng, supplied=None, prompt=None)


def test_the_excluded_paths_of_a_service_follow_its_address_names_and_port() -> None:
    def target(url: str, *exclude: str) -> WebTarget:
        return WebTarget(url=url, environment="test", exclude=exclude)

    web = WebConfig(
        targets=(
            target("http://192.0.2.5/", "/old/"),
            target("http://shop.example.test/app/", "/app/fragile/", "/old/"),
            target("https://192.0.2.5/", "/tls/"),
            target("http://192.0.2.6/", "/other-host/"),
        )
    )
    known = {"192.0.2.5", "shop.example.test"}
    assert web.excluded_at(known, 80) == ("/old/", "/app/fragile/")
    assert web.excluded_at(known, 443) == ("/tls/",)
    assert web.excluded_at(known, 8080) == ()
    assert web.excluded_at({"192.0.2.5"}, 80) == ("/old/",)
    # By name the application on 80 often answers on 443 as well, and the other way round.
    everything = ("/old/", "/app/fragile/", "/tls/")
    assert web.excluded_at(known, 80, "www.example.test") == everything
    assert web.excluded_at(known, 443, "www.example.test") == everything
    assert web.excluded_at(known, 8080, "www.example.test") == ()
    assert web.excluded_at(known, 8080, "shop.example.test") == ("/app/fragile/", "/old/")
