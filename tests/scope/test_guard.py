"""Scope enforcement: the tests that must never go red."""

from __future__ import annotations

import ipaddress
import random
from dataclasses import replace
from datetime import timedelta

import pytest

from sussus.engagement.models import EngagementError
from sussus.scope.addresses import AddressClass, IPAddress, classify_ip, normalize_ip
from sussus.scope.guard import OutOfScopeError, Permit, PermitError, Reason, ScopeDecision
from sussus.scope.targets import (
    HostnameTarget,
    IPTarget,
    RangeTarget,
    TargetIndex,
    parse_target,
)
from tests.helpers import NOW, WINDOW_END, WINDOW_START, load, make_guard


def reason(guard_args: tuple[list[str], list[str]], target: str, **kwargs: object) -> Reason:
    include, exclude = guard_args
    return make_guard(include, exclude).check(target, **kwargs).reason  # type: ignore[arg-type]


class TestCidrBoundaries:
    @pytest.mark.parametrize("address", ["10.20.0.0", "10.20.0.1", "10.20.0.254", "10.20.0.255"])
    def test_inside(self, address: str) -> None:
        assert make_guard(["10.20.0.0/24"]).check(address).allowed

    @pytest.mark.parametrize("address", ["10.19.255.255", "10.20.1.0", "10.20.1.1", "11.20.0.5"])
    def test_just_outside(self, address: str) -> None:
        decision = make_guard(["10.20.0.0/24"]).check(address)
        assert not decision.allowed
        assert decision.reason is Reason.DENIED_NOT_IN_SCOPE

    def test_single_address_entry(self) -> None:
        guard = make_guard(["192.168.1.10"])
        assert guard.check("192.168.1.10").allowed
        assert not guard.check("192.168.1.11").allowed
        assert not guard.check("192.168.1.9").allowed

    def test_range_is_inclusive_at_both_ends(self) -> None:
        guard = make_guard(["10.0.0.10-10.0.0.20"])
        assert guard.check("10.0.0.10").allowed
        assert guard.check("10.0.0.20").allowed
        assert not guard.check("10.0.0.9").allowed
        assert not guard.check("10.0.0.21").allowed

    def test_slash_31_and_32(self) -> None:
        guard = make_guard(["10.0.0.0/31", "10.0.1.7/32"])
        assert guard.check("10.0.0.0").allowed
        assert guard.check("10.0.0.1").allowed
        assert not guard.check("10.0.0.2").allowed
        assert guard.check("10.0.1.7").allowed
        assert not guard.check("10.0.1.6").allowed


class TestExclusions:
    def test_excluded_address_wins_over_include(self) -> None:
        decision = make_guard(["10.20.0.0/24"], ["10.20.0.1"]).check("10.20.0.1")
        assert decision.reason is Reason.DENIED_EXCLUDED
        assert decision.matched == "10.20.0.1"

    def test_excluded_range_boundaries(self) -> None:
        guard = make_guard(["10.20.0.0/24"], ["10.20.0.200-10.20.0.210"])
        assert guard.check("10.20.0.199").allowed
        assert not guard.check("10.20.0.200").allowed
        assert not guard.check("10.20.0.210").allowed
        assert guard.check("10.20.0.211").allowed

    def test_excluded_subnet(self) -> None:
        guard = make_guard(["10.20.0.0/16"], ["10.20.5.0/24"])
        assert not guard.check("10.20.5.77").allowed
        assert guard.check("10.20.6.1").allowed

    def test_exclusion_applies_to_explicitly_listed_address(self) -> None:
        guard = make_guard(["10.20.0.5", "10.20.0.0/24"], ["10.20.0.5"])
        assert guard.check("10.20.0.5").reason is Reason.DENIED_EXCLUDED

    def test_hostname_in_exclude_is_rejected_with_an_explanation(self) -> None:
        # An exclusion is enforced on addresses. A name would only stop requests
        # that use exactly that name, while the host stayed reachable by sweep,
        # IP-literal URL, alias or redirect: the file is refused, not half-honoured.
        with pytest.raises(EngagementError, match=r"scope\.exclude.*dc01\.lab\.test"):
            load(["10.20.0.0/24", "intranet.lab.test"], ["dc01.lab.test"])
        with pytest.raises(EngagementError, match=r"scope\.exclude"):
            load(["10.20.0.0/29"], ["fragile-db.lab.test", "10.20.0.1"])

    def test_hostname_cannot_be_both_included_and_excluded(self) -> None:
        with pytest.raises(EngagementError, match=r"scope\.exclude"):
            load(["10.20.0.0/24", "db.lab.test"], ["db.lab.test"])

    def test_no_hostname_exclusions_remain_in_the_model(self) -> None:
        scope = load(["10.20.0.0/24", "db.lab.test"], ["10.20.0.5"]).engagement.scope
        assert scope.exclude_hostnames == frozenset()
        assert [t.raw for t in scope.exclude_ip] == ["10.20.0.5"]

    def test_address_exclusion_holds_whatever_name_is_used(self) -> None:
        guard = make_guard(["10.20.0.0/24", "intranet.lab.test"], ["10.20.0.5"])
        assert guard.check("10.20.0.5").reason is Reason.DENIED_EXCLUDED
        assert guard.check("10.20.0.5", hostname="intranet.lab.test").reason is (
            Reason.DENIED_EXCLUDED
        )
        assert guard.check("10.20.0.6").allowed

    @pytest.mark.parametrize("raw", ["10.20.0.200-210", "10.20.0.1-5", "10.20.0.5O", "10.20.0.l"])
    def test_address_lookalike_exclusion_never_leaves_the_address_scannable(self, raw: str) -> None:
        # Nmap shorthand or a typo used to be read as a hostname, which excluded
        # nothing while the file validated. Now the file is refused.
        with pytest.raises(EngagementError, match=r"scope\.exclude"):
            make_guard(["10.20.0.0/24"], [raw])

    def test_first_matching_exclusion_is_reported(self) -> None:
        guard = make_guard(["10.20.0.0/24"], ["10.20.0.0/28", "10.20.0.5", "10.20.0.4-10.20.0.40"])
        assert guard.check("10.20.0.5").matched == "10.20.0.0/28"
        assert guard.check("10.20.0.16").matched == "10.20.0.4-10.20.0.40"
        assert guard.check("10.20.0.41").allowed

    def test_ipv4_mapped_ipv6_cannot_bypass_ipv4_exclusion(self) -> None:
        guard = make_guard(["10.20.0.0/24"], ["10.20.0.1"])
        assert guard.check("::ffff:10.20.0.1").reason is Reason.DENIED_EXCLUDED
        assert guard.check("::ffff:10.20.0.2").allowed  # judged as IPv4 10.20.0.2
        assert guard.check("::ffff:8.8.8.8").reason is Reason.DENIED_NOT_IN_SCOPE


class TestIpv6:
    def test_ula_network(self) -> None:
        guard = make_guard(["fd00:20::/64"])
        assert guard.check("fd00:20::1").allowed
        assert guard.check("fd00:20::ffff:ffff:ffff:ffff").allowed
        assert not guard.check("fd00:21::1").allowed
        assert not guard.check("fd00:20:0:1::1").allowed

    def test_non_canonical_spelling_is_the_same_address(self) -> None:
        guard = make_guard(["fd00:20::/64"], ["fd00:20::1"])
        assert guard.check("FD00:0020:0000:0000:0000:0000:0000:0001").reason is (
            Reason.DENIED_EXCLUDED
        )

    def test_zone_id_is_rejected(self) -> None:
        assert make_guard(["fd00:20::/64"]).check("fd00:20::1%eth0").reason is (
            Reason.DENIED_INVALID
        )

    def test_ipv4_scope_does_not_cover_ipv6(self) -> None:
        assert not make_guard(["10.20.0.0/24"]).check("fd00:20::1").allowed

    def test_ipv6_exclusion_range(self) -> None:
        guard = make_guard(["fd00:20::/64"], ["fd00:20::10-fd00:20::1f"])
        assert not guard.check("fd00:20::10").allowed
        assert not guard.check("fd00:20::1f").allowed
        assert guard.check("fd00:20::20").allowed


class TestAddressClasses:
    @pytest.mark.parametrize(
        "address", ["224.0.0.1", "239.255.255.250", "255.255.255.255", "0.0.0.0", "ff02::1", "::"]
    )
    def test_forbidden_classes_are_always_denied(self, address: str) -> None:
        guard = make_guard(["10.0.0.0/8"])
        assert guard.check(address).reason is Reason.DENIED_FORBIDDEN

    def test_public_address_not_in_scope(self) -> None:
        assert not make_guard(["10.0.0.0/8"]).check("8.8.8.8").allowed

    def test_public_address_allowed_only_when_listed_and_flagged(self) -> None:
        guard = make_guard(["203.0.113.10"], allow_public=True)
        assert guard.check("203.0.113.10").allowed
        assert not guard.check("203.0.113.11").allowed

    def test_cgnat_is_not_private(self) -> None:
        from sussus.engagement.models import EngagementError

        with pytest.raises(EngagementError, match="public"):
            make_guard(["100.64.0.0/24"])

    def test_metadata_address_needs_explicit_entry(self) -> None:
        swept_in = make_guard(["169.254.169.254", "10.0.0.0/8"])
        assert swept_in.check("169.254.169.254").allowed
        assert not make_guard(["10.0.0.0/8"]).check("169.254.169.254").allowed

    @pytest.mark.parametrize(
        ("address", "expected"),
        [
            ("169.254.169.254", AddressClass.METADATA),
            ("fd00:ec2::254", AddressClass.METADATA),  # AWS IMDS over IPv6
            ("fd00:ec2::253", AddressClass.METADATA),
            ("fd20:ce::254", AddressClass.METADATA),  # Google Cloud metadata over IPv6
            ("fd20:ce::253", AddressClass.PRIVATE),
            ("fd00:c1::a9fe:a9fe", AddressClass.METADATA),  # Oracle Cloud IMDS over IPv6
            ("fd00:c1::a9fe:a9fd", AddressClass.PRIVATE),
            ("fd00:42::42", AddressClass.METADATA),  # Scaleway metadata API over IPv6
            ("fd00:42::43", AddressClass.PRIVATE),
            ("169.254.42.42", AddressClass.LINK_LOCAL),  # Scaleway over IPv4
            ("169.254.169.253", AddressClass.LINK_LOCAL),
            ("fd00:ec3::254", AddressClass.PRIVATE),
            ("fd00:ec1:ffff:ffff:ffff:ffff:ffff:ffff", AddressClass.PRIVATE),
        ],
    )
    def test_metadata_addresses_have_their_own_class(
        self, address: str, expected: AddressClass
    ) -> None:
        assert classify_ip(normalize_ip(address)) is expected

    @pytest.mark.parametrize(
        ("wide", "metadata", "neighbour"),
        [
            ("fd00::/8", "fd00:ec2::254", "fd00:ec3::254"),
            ("fd00:ec2::/31", "fd00:ec2::254", "fd00:ec3::1"),
            ("fd20:ce::/64", "fd20:ce::254", "fd20:ce::253"),
            ("fd00::/8", "fd00:c1::a9fe:a9fe", "fd00:c1::1"),
            ("fd00:c1::a9fe:a9f0/124", "fd00:c1::a9fe:a9fe", "fd00:c1::a9fe:a9ff"),
            ("fd00:42::/64", "fd00:42::42", "fd00:42::43"),
            ("fd00:42::40-fd00:42::4f", "fd00:42::42", "fd00:42::41"),
            ("169.254.0.0/16", "169.254.169.254", "169.254.169.253"),
            ("169.254.169.250-169.254.169.255", "169.254.169.254", "169.254.169.255"),
        ],
    )
    def test_metadata_address_is_never_swept_in_by_a_wider_entry(
        self, wide: str, metadata: str, neighbour: str
    ) -> None:
        guard = make_guard([wide])
        assert guard.check(metadata, 80).reason is Reason.DENIED_SPECIAL_NOT_EXPLICIT
        assert guard.check(neighbour, 80).allowed

    @pytest.mark.parametrize(
        "include",
        [
            ["fd00:ec2::254", "fd00::/8"],
            ["fd00::/8", "fd00:ec2::254"],
            ["fd00::/8", "fd00:ec2::250-fd00:ec2::254"],
            ["fd00::/8", "fd00:ec2::/32"],
        ],
    )
    def test_ipv6_metadata_address_listed_on_purpose_is_allowed(self, include: list[str]) -> None:
        decision = make_guard(include).check("fd00:ec2::254", 80)
        assert decision.reason is Reason.ALLOWED_INCLUDE
        assert decision.matched == next(entry for entry in include if "ec2" in entry)

    @pytest.mark.parametrize("address", ["fd00:c1::a9fe:a9fe", "fd00:42::42"])
    def test_single_address_metadata_entry_listed_on_purpose_is_allowed(self, address: str) -> None:
        decision = make_guard(["fd00::/8", address]).check(address, 80)
        assert decision.reason is Reason.ALLOWED_INCLUDE
        assert decision.matched == address

    def test_explicit_entry_is_judged_on_its_span_not_on_how_it_summarises(self) -> None:
        # .253/32 and .254/32 are blocks of different classes, but the entry
        # lies entirely in link-local space: it covers its link-local address
        # and, like any other link-local entry, not the metadata address.
        guard = make_guard(["169.254.169.253-169.254.169.254"])
        assert guard.check("169.254.169.253", 53).reason is Reason.ALLOWED_INCLUDE
        assert guard.check("169.254.169.254", 80).reason is Reason.DENIED_SPECIAL_NOT_EXPLICIT
        straddling = make_guard(["126.255.255.255-127.0.0.1"], allow_public=True)
        assert straddling.check("126.255.255.255", 80).allowed
        assert straddling.check("127.0.0.1", 80).reason is Reason.DENIED_SPECIAL_NOT_EXPLICIT

    def test_loopback_must_be_listed_explicitly(self) -> None:
        assert make_guard(["127.0.0.1"]).check("127.0.0.1").allowed
        assert not make_guard(["10.0.0.0/8"]).check("127.0.0.1").allowed
        assert not make_guard(["127.0.0.1"]).check("127.0.0.2").allowed

    def test_scanners_own_address_is_denied(self) -> None:
        guard = make_guard(["10.20.0.0/24"], own=["10.20.0.50"])
        assert guard.check("10.20.0.50").reason is Reason.DENIED_OWN_ADDRESS
        assert guard.check("10.20.0.51").allowed

    @pytest.mark.parametrize("target", ["", "not-an-ip", "10.20.0", "10.20.0.300", "10.20.0.1/24"])
    def test_garbage_is_denied(self, target: str) -> None:
        assert make_guard(["10.20.0.0/24"]).check(target).reason is Reason.DENIED_INVALID

    @pytest.mark.parametrize("port", [0, -1, 65536])
    def test_invalid_port(self, port: int) -> None:
        assert make_guard(["10.20.0.0/24"]).check("10.20.0.5", port).reason is (
            Reason.DENIED_INVALID
        )


class TestHostnames:
    def test_hostname_in_scope_covers_private_address(self) -> None:
        guard = make_guard(["intranet.lab.test"])
        decision = guard.check("10.99.0.5", hostname="intranet.lab.test")
        assert decision.reason is Reason.ALLOWED_HOSTNAME

    def test_hostname_in_scope_pointing_to_public_address_is_denied(self) -> None:
        guard = make_guard(["intranet.lab.test"])
        decision = guard.check("93.184.216.34", hostname="intranet.lab.test")
        assert decision.reason is Reason.DENIED_HOSTNAME_OUT_OF_SCOPE

    @pytest.mark.parametrize(
        "address",
        [
            "127.0.0.1",
            "169.254.169.254",
            "169.254.42.42",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "fd20:ce::254",
            "fd00:c1::a9fe:a9fe",
            "fd00:42::42",
        ],
    )
    def test_hostname_pointing_to_loopback_or_metadata_is_denied(self, address: str) -> None:
        guard = make_guard(["intranet.lab.test"])
        decision = guard.check(address, hostname="intranet.lab.test")
        assert decision.reason is Reason.DENIED_HOSTNAME_OUT_OF_SCOPE

    @pytest.mark.parametrize(
        "hostname",
        [
            "a\x1fb.lab.test",  # control character
            "www.lab.test\r\nX-Injected: 1",
            "www\n.lab.test",
            "a b.lab.test",
            "straße.lab.test",  # non-ASCII: must be written as an A-label
            "www.lab.test/path",
            "",
            "a" * 64 + ".lab.test",
        ],
    )
    def test_malformed_hostname_is_denied_even_for_an_address_in_scope(self, hostname: str) -> None:
        # The name travels in the permit to SNI and Host headers.
        guard = make_guard(["10.20.0.0/24", "www.lab.test"])
        decision = guard.check("10.20.0.5", 443, hostname=hostname)
        assert decision.reason is Reason.DENIED_INVALID
        with pytest.raises(OutOfScopeError):
            guard.authorize("10.20.0.5", 443, hostname=hostname)

    def test_non_ascii_spelling_does_not_match_a_listed_ascii_name(self) -> None:
        # IDNA 2003 maps "straße" to "strasse"; that mapping must not be applied.
        guard = make_guard(["strasse.lab.test"])
        assert not guard.check("10.99.0.5", hostname="straße.lab.test").allowed
        assert guard.check("10.99.0.5", hostname="STRASSE.lab.test.").allowed

    def test_unlisted_hostname_grants_nothing(self) -> None:
        guard = make_guard(["intranet.lab.test"])
        assert guard.check("10.99.0.5", hostname="other.lab.test").reason is (
            Reason.DENIED_NOT_IN_SCOPE
        )

    def test_hostname_does_not_override_ip_exclusion(self) -> None:
        guard = make_guard(["intranet.lab.test"], ["10.99.0.5"])
        assert guard.check("10.99.0.5", hostname="intranet.lab.test").reason is (
            Reason.DENIED_EXCLUDED
        )

    def test_address_without_hostname_is_not_covered_by_hostname_entry(self) -> None:
        assert not make_guard(["intranet.lab.test"]).check("10.99.0.5").allowed

    def test_unlisted_hostname_resolving_into_listed_cidr_is_allowed(self) -> None:
        # The address is in scope in its own right; the name is irrelevant.
        guard = make_guard(["10.20.0.0/24"])
        assert guard.check("10.20.0.7", hostname="app2.lab.test").allowed


class TestTimeWindow:
    def test_before_window(self) -> None:
        guard = make_guard(["10.20.0.0/24"], now=WINDOW_START - timedelta(seconds=1))
        assert guard.check("10.20.0.5").reason is Reason.DENIED_WINDOW_NOT_STARTED

    def test_window_start_is_inclusive_and_end_is_exclusive(self) -> None:
        assert make_guard(["10.20.0.0/24"], now=WINDOW_START).check("10.20.0.5").allowed
        ended = make_guard(["10.20.0.0/24"], now=WINDOW_END).check("10.20.0.5")
        assert ended.reason is Reason.DENIED_WINDOW_ENDED

    def test_ignore_window_is_only_for_planning(self) -> None:
        guard = make_guard(["10.20.0.0/24"], now=WINDOW_END + timedelta(hours=1))
        assert guard.check("10.20.0.5", ignore_window=True).allowed
        with pytest.raises(OutOfScopeError):
            guard.authorize("10.20.0.5", 80)

    def test_out_of_scope_stays_out_of_scope_when_window_ignored(self) -> None:
        guard = make_guard(["10.20.0.0/24"], now=WINDOW_END + timedelta(hours=1))
        assert not guard.check("10.21.0.5", ignore_window=True).allowed


class TestPermits:
    def test_authorize_returns_permit_for_normalised_address(self) -> None:
        permit = make_guard(["10.20.0.0/24"]).authorize("::ffff:10.20.0.5", 443)
        assert permit.ip == ipaddress.ip_address("10.20.0.5")
        assert permit.port == 443

    def test_authorize_raises_and_reports_denials(self) -> None:
        decisions: list[ScopeDecision] = []
        guard = make_guard(["10.20.0.0/24"], decisions=decisions)
        with pytest.raises(OutOfScopeError) as excinfo:
            guard.authorize("10.21.0.5", 80)
        assert excinfo.value.decision.reason is Reason.DENIED_NOT_IN_SCOPE
        assert [d.allowed for d in decisions] == [False]

    def test_hand_made_permit_is_rejected(self) -> None:
        guard = make_guard(["10.20.0.0/24"])
        forged = Permit(
            ip=ipaddress.ip_address("8.8.8.8"),
            port=53,
            proto="tcp",
            hostname=None,
            expires_at=WINDOW_END,
            engagement_sha256=guard.engagement_sha256,
            tag=b"\x00" * 32,
        )
        with pytest.raises(PermitError, match="not issued"):
            guard.verify(forged)

    def test_permit_cannot_be_retargeted(self) -> None:
        guard = make_guard(["10.20.0.0/24"])
        permit = guard.authorize("10.20.0.5", 80)
        guard.verify(permit)
        with pytest.raises(AttributeError):
            permit.ip = ipaddress.ip_address("8.8.8.8")  # type: ignore[misc]
        for altered in (
            replace(permit, ip=ipaddress.ip_address("8.8.8.8")),
            replace(permit, port=22),
            replace(permit, expires_at=WINDOW_END),
        ):
            with pytest.raises(PermitError, match="not issued"):
                guard.verify(altered)

    def test_permit_expires_with_the_window(self) -> None:
        guard = make_guard(["10.20.0.0/24"], now=WINDOW_END - timedelta(seconds=5))
        permit = guard.authorize("10.20.0.5", 80)
        assert permit.expires_at == WINDOW_END

    def test_expired_permit_is_rejected(self) -> None:
        clock = [NOW]
        from sussus.scope.guard import ScopeGuard
        from tests.helpers import load

        loaded = load(["10.20.0.0/24"])
        guard = ScopeGuard(loaded.engagement, loaded.sha256, clock=lambda: clock[0])
        permit = guard.authorize("10.20.0.5", 80)
        guard.verify(permit)
        clock[0] = NOW + timedelta(minutes=5)
        with pytest.raises(PermitError, match="expired"):
            guard.verify(permit)

    def test_permit_from_other_engagement_is_rejected(self) -> None:
        permit = make_guard(["10.20.0.0/24"]).authorize("10.20.0.5", 80)
        other = make_guard(["10.20.0.0/24"], ["10.20.0.99"])
        with pytest.raises(PermitError, match="different engagement"):
            other.verify(permit)

    def test_permit_without_hostname_differs_from_one_with_an_empty_hostname(self) -> None:
        # The tag used to cover a plain join of the fields, in which None and
        # "" (and fields containing the separator) were indistinguishable.
        guard = make_guard(["10.20.0.0/24"])
        permit = guard.authorize("10.20.0.5", 80)
        assert permit.hostname is None
        with pytest.raises(PermitError, match="not issued"):
            guard.verify(replace(permit, hostname=""))

    def test_permit_hostname_and_proto_cannot_be_altered(self) -> None:
        guard = make_guard(["10.20.0.0/24"])
        permit = guard.authorize("10.20.0.5", 443, hostname="app.lab.test")
        guard.verify(permit)
        for altered in (
            replace(permit, hostname=None),
            replace(permit, hostname=""),
            replace(permit, hostname="other.lab.test"),
            replace(permit, hostname="app.lab.test."),
            replace(permit, proto="udp"),
            replace(permit, proto="tcp\x1fapp.lab.test", hostname=None),  # type: ignore[arg-type]
            replace(permit, port="443"),  # type: ignore[arg-type]
            replace(permit, port=None, proto="443"),  # type: ignore[arg-type]
        ):
            with pytest.raises(PermitError, match="not issued"):
                guard.verify(altered)

    def test_permit_with_impossible_field_types_is_forged_not_a_crash(self) -> None:
        guard = make_guard(["10.20.0.0/24"])
        permit = guard.authorize("10.20.0.5", 80)
        for altered in (
            replace(permit, hostname=b"app.lab.test"),  # type: ignore[arg-type]
            replace(permit, port=object()),  # type: ignore[arg-type]
            replace(permit, expires_at="2026-12-06T06:00:00+00:00"),  # type: ignore[arg-type]
            replace(permit, tag="not bytes"),  # type: ignore[arg-type]
        ):
            with pytest.raises(PermitError, match="not issued"):
                guard.verify(altered)

    @pytest.mark.parametrize(
        "overrides",
        [
            {"hostname": b""},
            {"hostname": object()},
            {"port": object()},
            {"proto": b"tcp"},
            {"expires_at": "9999-01-01T00:00:00+00:00"},
        ],
    )
    @pytest.mark.parametrize("address", ["8.8.8.8", "10.20.0.1", "169.254.169.254"])
    def test_hand_made_permit_with_unserialisable_field_and_empty_tag_is_rejected(
        self, address: str, overrides: dict[str, object]
    ) -> None:
        # A field the tag cannot be computed over used to be compared against
        # an empty placeholder tag, which a hand-made permit could simply carry.
        guard = make_guard(["10.20.0.0/24"], ["10.20.0.1"])
        fields: dict[str, object] = {
            "ip": ipaddress.ip_address(address),
            "port": 53,
            "proto": "tcp",
            "hostname": None,
            "expires_at": WINDOW_END,
            "engagement_sha256": guard.engagement_sha256,
            "tag": b"",
        }
        forged = Permit(**{**fields, **overrides})  # type: ignore[arg-type]
        with pytest.raises(PermitError, match="not issued"):
            guard.verify(forged)

    def test_permit_carries_the_normalised_hostname(self) -> None:
        guard = make_guard(["10.20.0.0/24"])
        permit = guard.authorize("10.20.0.5", 443, hostname=" App.Lab.Test. ")
        assert permit.hostname == "app.lab.test"
        guard.verify(permit)


class TestLookups:
    """A DNS query is traffic: only names the engagement lists may be resolved."""

    INCLUDE = ("10.20.0.0/24", "www.lab.test")

    def test_listed_name_is_approved_and_normalised(self) -> None:
        decisions: list[ScopeDecision] = []
        guard = make_guard(self.INCLUDE, decisions=decisions)
        assert guard.authorize_lookup(" WWW.Lab.Test. ") == "www.lab.test"
        assert [d.as_audit() for d in decisions] == [
            {
                "allowed": True,
                "reason": "ALLOWED_LOOKUP",
                "target": " WWW.Lab.Test. ",
                "ip": None,
                "port": None,
                "proto": "dns",
                "hostname": "www.lab.test",
                "matched": "www.lab.test",
            }
        ]

    @pytest.mark.parametrize(
        "name",
        [
            "evil.test",
            "lab-2026-001-10-20-0-5.attacker.example",  # data smuggled out in a name
            "fileserver",  # single label: LLMNR/NetBIOS on many systems
            "printer.local",  # mDNS
            "wpad",
            "sub.www.lab.test",
            "lab.test",
        ],
    )
    def test_unlisted_name_is_refused_and_reported(self, name: str) -> None:
        decisions: list[ScopeDecision] = []
        guard = make_guard(self.INCLUDE, decisions=decisions)
        with pytest.raises(OutOfScopeError) as excinfo:
            guard.authorize_lookup(name)
        assert excinfo.value.decision.reason is Reason.DENIED_HOSTNAME_NOT_LISTED
        assert [(d.allowed, d.target, d.proto) for d in decisions] == [(False, name, "dns")]

    @pytest.mark.parametrize(
        "name",
        [
            "",
            "%31%30.20.0.5",
            "10.20.0.6,evil.test",
            "0x0a.0x14.0.5",
            "10.20.0.5",  # an address is not a name: it goes through authorize()
            "fd00:20::5",
            "www.lab.test\nevil.test",
            "www.lab.test/..",
            "www lab.test",
            "wëb.lab.test",
            "a" * 300 + ".test",
        ],
    )
    def test_malformed_name_is_refused(self, name: str) -> None:
        decisions: list[ScopeDecision] = []
        guard = make_guard(self.INCLUDE, decisions=decisions)
        with pytest.raises(OutOfScopeError) as excinfo:
            guard.authorize_lookup(name)
        assert excinfo.value.decision.reason is Reason.DENIED_INVALID
        assert len(decisions) == 1

    @pytest.mark.parametrize(
        ("offset", "expected"),
        [
            (WINDOW_START - NOW - timedelta(seconds=1), Reason.DENIED_WINDOW_NOT_STARTED),
            (WINDOW_END - NOW, Reason.DENIED_WINDOW_ENDED),
            (WINDOW_END - NOW + timedelta(days=1), Reason.DENIED_WINDOW_ENDED),
        ],
    )
    def test_listed_name_is_not_resolved_outside_the_window(
        self, offset: timedelta, expected: Reason
    ) -> None:
        decisions: list[ScopeDecision] = []
        guard = make_guard(self.INCLUDE, now=NOW + offset, decisions=decisions)
        with pytest.raises(OutOfScopeError) as excinfo:
            guard.authorize_lookup("www.lab.test")
        assert excinfo.value.decision.reason is expected
        assert [d.allowed for d in decisions] == [False]

    def test_window_edges(self) -> None:
        assert make_guard(self.INCLUDE, now=WINDOW_START).authorize_lookup("www.lab.test")
        last_moment = WINDOW_END - timedelta(microseconds=1)
        assert make_guard(self.INCLUDE, now=last_moment).authorize_lookup("www.lab.test")

    def test_name_inside_a_listed_network_still_needs_its_own_entry(self) -> None:
        # app2.lab.test may well resolve to 10.20.0.7, but nobody listed the
        # name, so the question is not put to a resolver.
        guard = make_guard(["10.20.0.0/24"])
        with pytest.raises(OutOfScopeError):
            guard.authorize_lookup("app2.lab.test")

    def test_an_approved_lookup_authorises_no_address(self) -> None:
        guard = make_guard(["www.lab.test"])
        name = guard.authorize_lookup("www.lab.test")
        assert not guard.check("8.8.8.8", 443, hostname=name).allowed
        assert not guard.check("169.254.169.254", 80, hostname=name).allowed
        assert not guard.check("10.99.0.5", 443).allowed


class TestTargetIndex:
    """The index must give exactly the answer of a walk over the entries."""

    @staticmethod
    def linear(entries: list[IPTarget], ip: IPAddress) -> IPTarget | None:
        return next((entry for entry in entries if entry.contains(ip)), None)

    @staticmethod
    def random_entry(rng: random.Random) -> IPTarget:
        base, width = rng.choice(
            [(int(ipaddress.ip_address("10.0.0.0")), 48), (int(ipaddress.ip_address("fd00::")), 48)]
        )
        first = rng.randrange(width)
        last = min(width - 1, first + rng.choice([0, 0, 1, 3, 7, 20, width]))
        make = ipaddress.ip_address
        target = parse_target(f"{make(base + first)}-{make(base + last)}")
        assert isinstance(target, RangeTarget)
        return target

    def test_agrees_with_a_linear_walk_on_random_overlapping_entries(self) -> None:
        rng = random.Random(20261201)
        probes = [
            ipaddress.ip_address(base + offset)
            for base in (int(ipaddress.ip_address("10.0.0.0")), int(ipaddress.ip_address("fd00::")))
            for offset in range(-2, 51)
        ]
        for _ in range(300):
            entries = [self.random_entry(rng) for _ in range(rng.randrange(0, 12))]
            index = TargetIndex(entries)
            for ip in probes:
                assert index.first(ip) is self.linear(entries, ip), (entries, ip)

            expected = [
                (ip, entry)
                for position, entry in enumerate(entries)
                for ip in probes
                if entry.contains(ip)
                and not any(earlier.contains(ip) for earlier in entries[:position])
            ]
            listed = list(index.addresses())
            assert listed == expected, entries
            assert all(got is want for (_, got), (_, want) in zip(listed, expected, strict=True))
            assert index.address_count == len(expected)

    def test_networks_and_ranges_of_both_versions(self) -> None:
        entries: list[IPTarget] = []
        for raw in ("10.0.0.0/30", "fd00::/126", "10.0.0.2-10.0.0.9", "10.0.0.0/24"):
            entry = parse_target(raw)
            assert not isinstance(entry, HostnameTarget)
            entries.append(entry)
        index = TargetIndex(entries)
        assert index.address_count == 256 + 4
        first = index.first(ipaddress.ip_address("10.0.0.3"))
        assert first is entries[0]
        assert index.first(ipaddress.ip_address("10.0.0.4")) is entries[2]
        assert index.first(ipaddress.ip_address("10.0.0.10")) is entries[3]
        assert index.first(ipaddress.ip_address("10.0.1.0")) is None
        assert index.first(ipaddress.ip_address("9.255.255.255")) is None
        assert index.first(ipaddress.ip_address("fd00::3")) is entries[1]
        assert index.first(ipaddress.ip_address("fd00::4")) is None
        # An IPv4 address is never matched by an IPv6 entry with the same integer.
        assert index.first(ipaddress.ip_address("0.0.0.1")) is None
        assert index.first(ipaddress.ip_address("::a00:1")) is None

    def test_empty_index(self) -> None:
        index = TargetIndex([])
        assert index.first(ipaddress.ip_address("10.0.0.1")) is None
        assert index.address_count == 0
        assert list(index.addresses()) == []

    def test_guard_decisions_match_a_linear_reference(self) -> None:
        include = ["10.20.0.0/24", "10.20.0.64/26", "10.20.1.5", "10.20.0.250-10.20.1.10"]
        exclude = ["10.20.0.1", "10.20.0.60-10.20.0.70", "10.20.1.0/30"]
        guard = make_guard(include, exclude)
        scope = guard.engagement.scope
        for offset in range(-3, 300):
            ip = ipaddress.ip_address(int(ipaddress.ip_address("10.20.0.0")) + offset)
            decision = guard.check(ip)
            excluded = self.linear(list(scope.exclude_ip), ip)
            included = self.linear(list(scope.include_ip), ip)
            if excluded is not None:
                assert (decision.reason, decision.matched) == (
                    Reason.DENIED_EXCLUDED,
                    excluded.raw,
                )
            elif included is not None:
                assert (decision.reason, decision.matched) == (
                    Reason.ALLOWED_INCLUDE,
                    included.raw,
                )
            else:
                assert decision.reason is Reason.DENIED_NOT_IN_SCOPE
