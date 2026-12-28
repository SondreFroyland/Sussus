"""Scan planning: what the address cap and the IPv6 deferral rule decide."""

from __future__ import annotations

import pytest

from sussus.discovery.ports import COMMON_TCP_PORTS, resolve_ports
from sussus.engagement.models import Limits
from sussus.scan.plan import (
    MAX_ENUMERATED_ADDRESSES,
    PlanError,
    ScanPlan,
    build_plan,
    parse_ports,
    port_rate_per_host,
    port_scan_hosts,
    port_scan_warnings,
)
from sussus.scope.addresses import IPAddress
from sussus.scope.guard import Proto, ScopeDecision, ScopeGuard
from tests.helpers import make_guard


def plan_for(guard: ScopeGuard) -> ScanPlan:
    return build_plan(guard, "0" * 64, parse_ports("top-1000"), now_state="open")


def plan(include: list[str], exclude: list[str] | None = None) -> ScanPlan:
    return plan_for(make_guard(include, exclude or []))


class TestCapIsOrderIndependent:
    @pytest.mark.parametrize("include", [["10.0.0.0/16", "fd00::5"], ["fd00::5", "10.0.0.0/16"]])
    def test_listed_ipv6_host_is_never_silently_dropped(self, include: list[str]) -> None:
        # 65 536 + 1 distinct addresses. The IPv6 host used to be relabelled
        # "too large to enumerate" and left out when it came last, and the
        # same file failed when it came first.
        with pytest.raises(PlanError, match="more than"):
            plan(include)

    @pytest.mark.parametrize(
        "include", [["10.0.0.0/16", "fd00::/120"], ["fd00::/120", "10.0.0.0/16"]]
    )
    def test_small_ipv6_block_is_not_deferred_because_of_other_entries(
        self, include: list[str]
    ) -> None:
        with pytest.raises(PlanError, match="more than"):
            plan(include)

    @pytest.mark.parametrize(
        "include",
        [
            ["10.0.0.0/16", "10.0.5.5"],
            ["10.0.5.5", "10.0.0.0/16"],
            ["10.0.0.0/16", "10.0.0.0/16", "10.0.128.0/17", "10.0.3.0-10.0.4.255"],
        ],
    )
    def test_duplicates_do_not_count_against_the_cap(self, include: list[str]) -> None:
        result = plan(include)
        assert len(result.targets) == MAX_ENUMERATED_ADDRESSES
        assert len({t.address for t in result.targets}) == MAX_ENUMERATED_ADDRESSES
        assert result.deferred == ()

    def test_cap_counts_excluded_addresses_too(self) -> None:
        # Skipped addresses are still enumerated and reported one by one.
        with pytest.raises(PlanError, match="more than"):
            plan(["10.0.0.0/16", "10.1.0.0"], ["10.0.0.0/24"])

    def test_one_ipv4_entry_over_the_cap_is_an_error(self) -> None:
        with pytest.raises(PlanError, match="more than"):
            plan(["10.0.0.0-10.1.0.0"])

    def test_oversized_ipv6_range_is_not_partly_swept(self) -> None:
        # 131 071 addresses: scope only. It used to be summarised into blocks,
        # of which the first 65 535 addresses were planned for scanning.
        result = plan(["fd00::1-fd00::1:ffff", "fd00::5"])
        assert [t.address for t in result.targets] == ["fd00::5"]
        assert [d.entry for d in result.deferred] == ["fd00::1-fd00::1:ffff"]
        assert "too large to enumerate" in result.deferred[0].note

    def test_same_ipv6_space_as_block_or_range_gives_the_same_plan(self) -> None:
        as_block = plan(["fd00::/111"])
        as_range = plan(["fd00::-fd00::1:ffff"])
        assert as_block.targets == as_range.targets == ()
        assert [d.note for d in as_block.deferred] == [d.note for d in as_range.deferred]

    def test_listed_ipv6_host_is_scanned_beside_a_large_ipv4_scope(self) -> None:
        result = plan(["10.0.0.0/17", "fd00:20::/64", "fd00:20::10"])
        assert result.targets[-1].address == "fd00:20::10"
        assert len(result.targets) == 32_769
        assert [d.entry for d in result.deferred] == ["fd00:20::/64"]

    def test_ipv6_entry_of_exactly_the_cap_is_enumerated(self) -> None:
        result = plan(["fd00:20::/112"])
        assert len(result.targets) == MAX_ENUMERATED_ADDRESSES
        assert result.deferred == ()


class TestPlanContent:
    def test_order_follows_the_file_and_each_address_keeps_its_first_entry(self) -> None:
        result = plan(["10.20.0.4-10.20.0.6", "fd00:20::10", "10.20.0.0/29", "www.lab.test"])
        assert [(t.address, t.source) for t in result.targets] == [
            ("10.20.0.4", "10.20.0.4-10.20.0.6"),
            ("10.20.0.5", "10.20.0.4-10.20.0.6"),
            ("10.20.0.6", "10.20.0.4-10.20.0.6"),
            ("fd00:20::10", "fd00:20::10"),
            ("10.20.0.0", "10.20.0.0/29"),
            ("10.20.0.1", "10.20.0.0/29"),
            ("10.20.0.2", "10.20.0.0/29"),
            ("10.20.0.3", "10.20.0.0/29"),
            ("10.20.0.7", "10.20.0.0/29"),
        ]
        assert [d.entry for d in result.deferred] == ["www.lab.test"]

    def test_excluded_addresses_are_listed_as_skipped(self) -> None:
        result = plan(["10.20.0.0/29"], ["10.20.0.1", "10.20.0.6-10.20.0.9"])
        assert [t.address for t in result.targets] == [f"10.20.0.{n}" for n in (0, 2, 3, 4, 5)]
        assert [(s.address, s.source, s.reason) for s in result.skipped] == [
            ("10.20.0.1", "10.20.0.0/29", "denied: listed in scope.exclude"),
            ("10.20.0.6", "10.20.0.0/29", "denied: listed in scope.exclude"),
            ("10.20.0.7", "10.20.0.0/29", "denied: listed in scope.exclude"),
        ]

    def test_metadata_address_inside_a_wider_range_is_skipped(self) -> None:
        result = plan(["fd00:ec1:ffff:ffff:ffff:ffff:ffff:fffe-fd00:ec2::1"])
        assert [t.address for t in result.targets] == [
            "fd00:ec1:ffff:ffff:ffff:ffff:ffff:fffe",
            "fd00:ec1:ffff:ffff:ffff:ffff:ffff:ffff",
        ]
        assert [(s.address, s.reason) for s in result.skipped] == [
            ("fd00:ec2::", "denied: loopback/link-local/metadata must be listed explicitly"),
            ("fd00:ec2::1", "denied: loopback/link-local/metadata must be listed explicitly"),
        ]

    def test_other_providers_ipv6_metadata_addresses_are_skipped_too(self) -> None:
        # Oracle Cloud (fd00:c1::a9fe:a9fe) and Scaleway (fd00:42::42).
        result = plan(["fd00:42::40/126", "fd00:c1::a9fe:a9fc/126"])
        assert [t.address for t in result.targets] == [
            "fd00:42::40",
            "fd00:42::41",
            "fd00:42::43",
            "fd00:c1::a9fe:a9fc",
            "fd00:c1::a9fe:a9fd",
            "fd00:c1::a9fe:a9ff",
        ]
        assert [s.address for s in result.skipped] == ["fd00:42::42", "fd00:c1::a9fe:a9fe"]

    def test_plan_is_what_the_guard_decides(self) -> None:
        include = ["10.20.0.0/26", "10.20.0.32-10.20.0.80", "10.20.1.7"]
        guard = make_guard(include, ["10.20.0.10-10.20.0.20", "10.20.0.64/28"], own=["10.20.0.50"])
        result = plan_for(guard)
        listed = {t.address for t in result.targets} | {s.address for s in result.skipped}
        assert len(listed) == len(result.targets) + len(result.skipped) == 81 + 1
        for target in result.targets:
            assert guard.check(target.address, ignore_window=True).allowed
        for skipped in result.skipped:
            decision = guard.check(skipped.address, ignore_window=True)
            assert not decision.allowed
            assert decision.reason.value == skipped.reason


class TestPlanCost:
    def test_every_distinct_address_is_checked_exactly_once(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Overlapping entries used to be walked again address by address.
        include = ["10.20.0.0/24"] * 20 + ["10.20.0.0-10.20.1.255", "10.20.0.7"]
        guard = make_guard(include)
        checked: list[str] = []
        real_check = guard.check

        def counting_check(
            target: str | IPAddress,
            port: int | None = None,
            proto: Proto = "tcp",
            *,
            hostname: str | None = None,
            ignore_window: bool = False,
        ) -> ScopeDecision:
            checked.append(str(target))
            return real_check(target, port, proto, hostname=hostname, ignore_window=ignore_window)

        monkeypatch.setattr(guard, "check", counting_check)
        result = plan_for(guard)
        assert len(result.targets) == 512
        assert len(checked) == len(set(checked)) == 512

    def test_many_single_address_entries_do_not_need_a_walk_per_address(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 2 000 include and 500 exclude entries. Deciding each address by
        # walking every entry made this quadratic; the entries' own
        # ``contains`` is no longer consulted at all.
        from sussus.scope import targets

        def unexpected(self: object, ip: IPAddress) -> bool:
            raise AssertionError("linear walk over scope entries")

        include = [f"10.20.{n // 250}.{n % 250}" for n in range(2000)]
        exclude = [f"10.20.{n // 250}.{n % 250}" for n in range(0, 2000, 4)]
        guard = make_guard(include, exclude)
        monkeypatch.setattr(targets.NetworkTarget, "contains", unexpected)
        monkeypatch.setattr(targets.RangeTarget, "contains", unexpected)
        result = plan_for(guard)
        assert len(result.targets) == 1500
        assert len(result.skipped) == 500


class TestPortRateIsSharedByTheHostsScannedAtOnce:
    def limits(self, **values: float) -> Limits:
        return Limits(**{"port_scan_pps": 1000, "max_hosts_parallel": 16, **values})

    def test_one_host_gets_the_whole_budget(self) -> None:
        # The owner's scan (2026-12-07): one host got 1000/16 = 62.5 probes/s,
        # and 65535 ports could not finish within the 900 s host timeout.
        assert port_scan_hosts(self.limits(), 1, deferred=False) == 1
        assert port_rate_per_host(self.limits(), 1, deferred=False) == 1000

    def test_the_split_never_exceeds_the_budget(self) -> None:
        limits = self.limits()
        for targets in (1, 2, 5, 16, 17, 4096):
            hosts = port_scan_hosts(limits, targets, deferred=False)
            assert hosts == min(16, targets)
            assert hosts * port_rate_per_host(limits, targets, deferred=False) <= 1000

    def test_names_resolved_later_count_as_the_maximum(self) -> None:
        assert port_scan_hosts(self.limits(), 1, deferred=True) == 16

    def test_a_plan_records_the_rate(self) -> None:
        assert plan(["10.0.0.5"]).port_rate == Limits().port_scan_pps
        assert plan(["10.0.0.0/28"]).port_rate == Limits().port_scan_pps / 10

    def test_warns_when_a_host_cannot_finish_within_the_host_timeout(self) -> None:
        full = parse_ports("1-65535")
        (warning,) = port_scan_warnings(self.limits(max_hosts_parallel=16), full, 16, False)
        assert "65535 ports at 62.5 probes/s" in warning
        assert "the rate with 16 host(s) up" in warning
        assert "host timeout of 15 min" in warning
        assert port_scan_warnings(self.limits(), full, 1, False) == ()
        assert port_scan_warnings(self.limits(), parse_ports("top-1000"), 16, False) == ()


class TestPortsOfTheChecks:
    def test_only_a_specification_that_asks_for_them_gets_them(self) -> None:
        spec = parse_ports("Top-1000+checks")
        assert (spec.raw, spec.top, spec.ports) == ("top-1000+checks", 1000, ())
        assert spec.describe() == "1000 most common TCP ports"
        more = spec.with_check_ports([8096, 6379, 8096])
        assert (more.top, more.ports) == (1000, (6379, 8096))
        assert more.describe() == "1000 most common TCP ports, and every port the checks are for"
        for exact in ("top-1000", "22,80", "1-65535"):
            assert parse_ports(exact).with_check_ports([8096]) == parse_ports(exact)

    @pytest.mark.parametrize("raw", ["22,80+checks", "+checks", "top-10+check", "top-10,80"])
    def test_it_goes_with_a_top_n_only(self, raw: str) -> None:
        with pytest.raises(PlanError):
            parse_ports(raw)

    def test_the_connect_engine_scans_them_after_its_own_list(self) -> None:
        spec = parse_ports("top-3+checks").with_check_ports([80, 8096])
        assert resolve_ports(spec) == (*COMMON_TCP_PORTS[:3], 8096)
