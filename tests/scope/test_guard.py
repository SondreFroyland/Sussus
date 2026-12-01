"""Scope enforcement: the tests that must never go red."""

from __future__ import annotations

import ipaddress
from dataclasses import replace
from datetime import timedelta

import pytest

from sussus.scope.guard import OutOfScopeError, Permit, PermitError, Reason, ScopeDecision
from tests.helpers import NOW, WINDOW_END, WINDOW_START, make_guard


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

    def test_excluded_hostname(self) -> None:
        guard = make_guard(["10.20.0.0/24", "db.lab.test"], ["db.lab.test"])
        decision = guard.check("10.20.0.9", hostname="DB.lab.test.")
        assert decision.reason is Reason.DENIED_EXCLUDED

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

    @pytest.mark.parametrize("address", ["127.0.0.1", "169.254.169.254", "::1"])
    def test_hostname_pointing_to_loopback_or_metadata_is_denied(self, address: str) -> None:
        guard = make_guard(["intranet.lab.test"])
        assert not guard.check(address, hostname="intranet.lab.test").allowed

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
