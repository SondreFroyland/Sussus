from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from sussus.engagement.confirm import AuthorizationNotConfirmedError, confirm_authorization
from sussus.engagement.models import EngagementError, load_engagement, parse_engagement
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
    with pytest.raises(EngagementError):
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

    @pytest.mark.parametrize("entry", ["0.0.0.0/0", "224.0.0.0/24", "::/0", "ff02::1"])
    def test_forbidden_ranges_can_never_be_listed(self, entry: str) -> None:
        with pytest.raises(EngagementError, match="never"):
            load([entry], allow_public=True, allow_large_public_ranges=True)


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
