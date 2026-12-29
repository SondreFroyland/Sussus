"""Nmap is only ever pointed at authorised addresses, and only believed about those."""

from __future__ import annotations

import ipaddress
import json
import threading
from collections.abc import Callable, Iterable, Iterator, MutableMapping, Sequence
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
import structlog

from sussus.audit.log import AuditLog
from sussus.discovery import nmap_scanner
from sussus.discovery.base import Scanner, ScanTarget
from sussus.discovery.connect_scanner import MAX_PORT_WORKERS
from sussus.discovery.models import Host
from sussus.discovery.nmap_scanner import DISCOVERY_CHUNK, NmapRunError, NmapScanner
from sussus.discovery.nmap_xml import NmapRun, parse_nmap_xml
from sussus.engagement.models import Limits
from sussus.net.backend import NmapCommand, ProcessResult
from sussus.net.guarded import GuardedNet
from sussus.net.nmap import (
    FORBIDDEN_OPTIONS,
    UDP_PORTS,
    NmapInfo,
    NmapOptionError,
    check_options,
)
from sussus.scan.plan import PortSpec, parse_ports
from sussus.scope.addresses import IPNetwork, normalize_ip
from sussus.scope.guard import OutOfScopeError, Reason, ScopeDecision, ScopeGuard
from tests.helpers import WINDOW_END, WINDOW_START, FakeBackend, fast_limiter, make_guard, make_net

FIXTURES = Path(__file__).parent.parent / "fixtures" / "nmap"

INCLUDE = ["10.20.0.0/24", "fd00:20::/120"]
EXCLUDE = ["10.20.0.66", "10.20.0.200-10.20.0.203", "fd00:20::66"]
UNPRIVILEGED = NmapInfo("/usr/bin/nmap", (7, 95), "7.95", privileged=False)
PRIVILEGED = NmapInfo("/usr/bin/nmap", (7, 95), "7.95", privileged=True)
WSL_ROOT = NmapInfo("/usr/bin/nmap", (7, 95), "7.95", privileged=True, wsl=True)
LIMITS = Limits(port_scan_pps=300, max_hosts_parallel=10, host_timeout_s=900)
TOP_100 = parse_ports("top-100")

type Handler = Callable[[NmapCommand, tuple[str, ...]], ProcessResult]


def exclusions(guard: ScopeGuard) -> tuple[IPNetwork, ...]:
    """The engagement's exclusions the way the scan runner hands them over."""
    return tuple(net for entry in guard.engagement.scope.exclude_ip for net in entry.networks())


def scanner_for(
    backend: FakeBackend,
    *,
    info: NmapInfo = UNPRIVILEGED,
    guard: ScopeGuard | None = None,
    limits: Limits = LIMITS,
    audit: AuditLog | None = None,
) -> NmapScanner:
    guard = guard or make_guard(INCLUDE, EXCLUDE)
    net = GuardedNet(guard, fast_limiter(), backend, audit) if audit else make_net(guard, backend)
    return NmapScanner(net, info, limits, exclusions(guard))


def targets(*addresses: str) -> list[ScanTarget]:
    return [ScanTarget(normalize_ip(address)) for address in addresses]


def host_element(
    address: str, *, state: str = "up", reason: str = "syn-ack", body: str = ""
) -> str:
    kind = "ipv6" if ":" in address else "ipv4"
    return (
        f'<host><status state="{state}" reason="{reason}" reason_ttl="0"/>'
        f'<address addr="{address}" addrtype="{kind}"/>{body}</host>\n'
    )


def open_port(port: int, proto: str = "tcp", name: str = "http") -> str:
    return (
        f'<port protocol="{proto}" portid="{port}">'
        '<state state="open" reason="syn-ack" reason_ttl="0"/>'
        f'<service name="{name}" method="table" conf="3"/></port>'
    )


def nmap_xml(hosts: Iterable[str], *, up: int | None = None, total: int | None = None) -> bytes:
    hosts = list(hosts)
    up = len(hosts) if up is None else up
    total = up if total is None else total
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE nmaprun>\n'
        '<nmaprun scanner="nmap" version="7.95" xmloutputversion="1.05">\n'
        '<verbose level="0"/><debugging level="0"/>\n' + "".join(hosts) + "<runstats>"
        '<finished time="1" elapsed="1" exit="success"/>'
        f'<hosts up="{up}" down="{total - up}" total="{total}"/></runstats>\n</nmaprun>\n'
    ).encode()


def ok(xml: bytes) -> ProcessResult:
    return ProcessResult(0, xml, b"")


def everything_is_up(command: NmapCommand, run_targets: tuple[str, ...]) -> ProcessResult:
    if "-sn" in command.options:
        return ok(nmap_xml(host_element(t) for t in run_targets))
    proto = "udp" if "-sU" in command.options else "tcp"
    port = 53 if proto == "udp" else 80
    body = f"<ports>{open_port(port, proto)}</ports>"
    return ok(nmap_xml(host_element(t, reason="user-set", body=body) for t in run_targets))


def option_value(options: Sequence[str], name: str) -> str:
    assert options.count(name) == 1, f"{name} must appear exactly once in {options}"
    return options[options.index(name) + 1]


def audit_events(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


@pytest.fixture(autouse=True)
def logged() -> Iterator[list[MutableMapping[str, Any]]]:
    """Collect the scanner's log events instead of printing them.

    Also keeps these tests independent of test order: the CLI tests leave
    structlog configured to print to a stream that pytest has since closed,
    and a scanner warning would then fail on the write.
    """
    with structlog.testing.capture_logs() as entries:
        yield entries


def test_implements_the_scanner_protocol() -> None:
    scanner: Scanner = scanner_for(FakeBackend())
    assert scanner.engine == "nmap"
    assert scanner.describe() == "Nmap 7.95, TCP connect scan with version detection (unprivileged)"
    privileged = scanner_for(FakeBackend(), info=PRIVILEGED).describe()
    assert privileged.startswith("Nmap 7.95, TCP SYN scan with version detection")
    assert "UDP" in privileged
    assert "(privileged)" in privileged
    wsl = scanner_for(FakeBackend(), info=WSL_ROOT).describe()
    assert wsl.startswith("Nmap 7.95, TCP connect scan with version detection")
    assert "WSL" in wsl and "no UDP" in wsl


class TestConstruction:
    """Unusable settings are refused before any traffic, not in the middle of a scan."""

    def test_rate_too_low_for_nmap_is_refused(self) -> None:
        backend = FakeBackend()
        with pytest.raises(NmapOptionError, match="max_rate"):
            scanner_for(backend, limits=Limits.model_construct(port_scan_pps=0.001))
        assert backend.nmap_runs == []

    def test_exclusions_must_be_networks(self) -> None:
        guard = make_guard(INCLUDE, EXCLUDE)
        bogus: Any = ["10.20.0.66 --script vuln"]
        with pytest.raises(NmapOptionError, match="ipaddress networks"):
            NmapScanner(make_net(guard, FakeBackend()), UNPRIVILEGED, LIMITS, bogus)

    def test_lowest_rate_nmap_accepts(self) -> None:
        scanner = scanner_for(FakeBackend(), limits=Limits.model_construct(port_scan_pps=0.01))
        assert scanner.warnings == ()


class TestOnlyAuthorisedTargetsReachNmap:
    async def test_out_of_scope_and_excluded_targets_never_reach_the_backend(self) -> None:
        backend = FakeBackend()
        backend.nmap_handler = everything_is_up
        scanner = scanner_for(backend)
        found = await scanner.discover(
            targets(
                "10.20.0.5",
                "10.20.0.66",  # excluded
                "10.20.0.201",  # inside an excluded range
                "10.21.0.9",  # not in scope
                "8.8.8.8",  # public
                "127.0.0.1",  # loopback
                "169.254.169.254",  # cloud metadata
                "10.20.0.8",
            )
        )
        assert found == {"10.20.0.5": "syn-ack", "10.20.0.8": "syn-ack"}
        assert [run_targets for _, run_targets in backend.nmap_runs] == [("10.20.0.5", "10.20.0.8")]
        assert backend.contacted_hosts == {"10.20.0.5", "10.20.0.8"}

    async def test_ipv6_out_of_scope_and_excluded(self) -> None:
        backend = FakeBackend()
        backend.nmap_handler = everything_is_up
        found = await scanner_for(backend).discover(
            targets("fd00:20::10", "fd00:20::66", "fd00:21::1", "2001:4860:4860::8888")
        )
        assert found == {"fd00:20::10": "syn-ack"}
        assert backend.contacted_hosts == {"fd00:20::10"}

    async def test_ipv4_mapped_ipv6_cannot_slip_past_an_ipv4_exclusion(self) -> None:
        backend = FakeBackend()
        backend.nmap_handler = everything_is_up
        scanner = scanner_for(backend)
        mapped_excluded = ScanTarget(ipaddress.IPv6Address("::ffff:10.20.0.66"))
        mapped_allowed = ScanTarget(ipaddress.IPv6Address("::ffff:10.20.0.5"))
        found = await scanner.discover([mapped_excluded, mapped_allowed])
        assert found == {"10.20.0.5": "syn-ack"}
        ((options, run_targets),) = backend.nmap_runs
        assert run_targets == ("10.20.0.5",)
        assert "-6" not in options  # judged and scanned as the IPv4 address it is

    async def test_discovery_with_only_out_of_scope_targets_does_not_start_nmap(self) -> None:
        backend = FakeBackend()
        backend.nmap_handler = everything_is_up
        with pytest.raises(OutOfScopeError):
            await scanner_for(backend).discover(targets("10.21.0.9", "10.20.0.66", "8.8.8.8"))
        assert backend.nmap_runs == []

    @pytest.mark.parametrize(
        ("address", "reason"),
        [
            ("10.21.0.9", Reason.DENIED_NOT_IN_SCOPE),
            ("10.20.0.66", Reason.DENIED_EXCLUDED),
            ("10.20.0.202", Reason.DENIED_EXCLUDED),
            ("fd00:20::66", Reason.DENIED_EXCLUDED),
            ("8.8.8.8", Reason.DENIED_NOT_IN_SCOPE),
            ("224.0.0.1", Reason.DENIED_FORBIDDEN),
        ],
    )
    async def test_port_scan_of_a_denied_host_does_not_start_nmap(
        self, address: str, reason: Reason
    ) -> None:
        backend = FakeBackend()
        backend.nmap_handler = everything_is_up
        for info in (UNPRIVILEGED, PRIVILEGED):
            with pytest.raises(OutOfScopeError) as excinfo:
                await scanner_for(backend, info=info).scan_host(targets(address)[0], TOP_100)
            assert excinfo.value.decision.reason is reason
        assert backend.nmap_runs == []

    async def test_the_scanners_own_address_is_never_scanned(self) -> None:
        backend = FakeBackend()
        backend.nmap_handler = everything_is_up
        guard = make_guard(INCLUDE, EXCLUDE, own=["10.20.0.50"])
        scanner = scanner_for(backend, guard=guard)
        found = await scanner.discover(targets("10.20.0.50", "10.20.0.5"))
        assert found == {"10.20.0.5": "syn-ack"}
        assert backend.contacted_hosts == {"10.20.0.5"}

    async def test_port_scan_targets_exactly_the_one_host(self) -> None:
        backend = FakeBackend()
        backend.nmap_handler = everything_is_up
        host = await scanner_for(backend, info=PRIVILEGED).scan_host(
            targets("10.20.0.5")[0], TOP_100
        )
        assert [run_targets for _, run_targets in backend.nmap_runs] == [("10.20.0.5",)] * 3
        assert host.address == "10.20.0.5"


class TestTimeWindow:
    @pytest.mark.parametrize(
        ("now", "reason"),
        [
            (WINDOW_START - timedelta(seconds=1), Reason.DENIED_WINDOW_NOT_STARTED),
            (WINDOW_END, Reason.DENIED_WINDOW_ENDED),
            (WINDOW_END + timedelta(days=1), Reason.DENIED_WINDOW_ENDED),
        ],
    )
    async def test_outside_the_window_nothing_runs(self, now: Any, reason: Reason) -> None:
        backend = FakeBackend()
        backend.nmap_handler = everything_is_up
        scanner = scanner_for(backend, info=PRIVILEGED, guard=make_guard(INCLUDE, EXCLUDE, now=now))
        with pytest.raises(OutOfScopeError) as excinfo:
            await scanner.discover(targets("10.20.0.5", "fd00:20::10"))
        assert excinfo.value.decision.reason is reason
        with pytest.raises(OutOfScopeError) as excinfo:
            await scanner.scan_host(targets("10.20.0.5")[0], TOP_100)
        assert excinfo.value.decision.reason is reason
        assert backend.nmap_runs == []

    async def test_window_closing_during_the_sweep_stops_every_later_run(self) -> None:
        clock = [WINDOW_END - timedelta(minutes=1)]
        loaded_guard = make_guard(INCLUDE, EXCLUDE)
        guard = ScopeGuard(
            loaded_guard.engagement, loaded_guard.engagement_sha256, clock=lambda: clock[0]
        )
        backend = FakeBackend()

        def handler(command: NmapCommand, run_targets: tuple[str, ...]) -> ProcessResult:
            clock[0] = WINDOW_END + timedelta(seconds=1)  # the sweep outlasts the window
            return everything_is_up(command, run_targets)

        backend.nmap_handler = handler
        scanner = scanner_for(backend, info=PRIVILEGED, guard=guard)
        with pytest.raises(OutOfScopeError) as excinfo:
            await scanner.scan_host(targets("10.20.0.5")[0], TOP_100)
        assert excinfo.value.decision.reason is Reason.DENIED_WINDOW_ENDED
        assert len(backend.nmap_runs) == 1
        assert not {"-sU", "-sV"} & set(backend.nmap_runs[0][0])


class TestCommandsThatReachTheBackend:
    async def all_runs(self, info: NmapInfo) -> list[tuple[tuple[str, ...], tuple[str, ...]]]:
        backend = FakeBackend()
        backend.nmap_handler = everything_is_up
        scanner = scanner_for(backend, info=info)
        await scanner.discover(targets("10.20.0.5", "fd00:20::10"))
        await scanner.scan_host(targets("10.20.0.5")[0], TOP_100)
        await scanner.scan_host(targets("fd00:20::10")[0], parse_ports("22,443"))
        expected = 8 if info.privileged else 6  # sweep, -sV and as root UDP per host
        assert len(backend.nmap_runs) == expected
        return backend.nmap_runs

    @pytest.mark.parametrize("info", [UNPRIVILEGED, PRIVILEGED])
    async def test_no_dns_and_only_allow_listed_options_in_every_run(self, info: NmapInfo) -> None:
        for options, _ in await self.all_runs(info):
            assert "-n" in options
            assert "-T3" in options
            assert option_value(options, "-oX") == "-"
            check_options(options)
            for token in options:
                assert not any(token.startswith(bad) for bad in FORBIDDEN_OPTIONS), token

    @pytest.mark.parametrize("info", [UNPRIVILEGED, PRIVILEGED])
    async def test_exclusions_are_repeated_as_exclude_in_every_run(self, info: NmapInfo) -> None:
        for options, run_targets in await self.all_runs(info):
            excluded = option_value(options, "--exclude").split(",")
            nets = [ipaddress.ip_network(item) for item in excluded]
            if "-6" in options:
                assert excluded == ["fd00:20::66/128"]
            else:
                assert excluded == ["10.20.0.66/32", "10.20.0.200/30"]
            # The two barriers agree: no target lies inside an excluded block.
            for target in run_targets:
                ip = ipaddress.ip_address(target)
                assert not any(ip.version == net.version and ip in net for net in nets)

    async def test_address_families_are_never_mixed_in_one_run(self) -> None:
        for options, run_targets in await self.all_runs(PRIVILEGED):
            versions = {ipaddress.ip_address(t).version for t in run_targets}
            assert versions == ({6} if "-6" in options else {4})

    async def test_rates_and_timeouts_come_from_the_engagement_limits(self) -> None:
        runs = await self.all_runs(PRIVILEGED)
        for options, _ in runs:
            if "-sn" in options:
                assert option_value(options, "--max-rate") == "300"
                assert "--host-timeout" not in options
                assert "-Pn" not in options
                # Counted over the whole run, so in a sweep of many
                # addresses it would bound nothing per host.
                assert "--max-parallelism" not in options
            else:
                # 300 probes/s shared by 10 hosts scanned in parallel.
                assert option_value(options, "--max-rate") == "30"
                timeout = option_value(options, "--host-timeout")
                # Service detection gets what the sweep left of the 900 s.
                assert 890 <= float(timeout.removesuffix("s")) <= 900
                assert "-Pn" in options
                # Limits.per_host_concurrency, which defaults to 2; the sweep,
                # which opens no connection to a service, has its own cap.
                cap = "2" if "-sV" in options else "8"
                assert option_value(options, "--max-parallelism") == cap

    @pytest.mark.parametrize("info", [UNPRIVILEGED, PRIVILEGED])
    async def test_version_detection_is_capped_by_per_host_concurrency(
        self, info: NmapInfo
    ) -> None:
        # Without the option Nmap's version detection keeps up to 20
        # connections to the host open at -T3, whatever --max-rate says.
        backend = FakeBackend()
        backend.nmap_handler = everything_is_up
        scanner = scanner_for(backend, info=info, limits=Limits(per_host_concurrency=5))
        await scanner.scan_host(targets("10.20.0.5")[0], TOP_100)
        (sweep, _), *detection = backend.nmap_runs
        assert "-sV" not in sweep
        assert option_value(sweep, "--max-parallelism") == "8"
        assert len(detection) == (2 if info.privileged else 1)
        for options, run_targets in detection:
            assert "-sV" in options
            assert option_value(options, "--max-parallelism") == "5"
            # Nmap counts the cap over the run; one target per run is what
            # makes it a per-host cap.
            assert len(run_targets) == 1

    async def test_udp_scan_never_touches_snmp(self) -> None:
        # Nmap cannot probe 161/udp without sending the community string
        # "public", which is a credential guess (see UDP_PORTS).
        udp_runs = [o for o, _ in await self.all_runs(PRIVILEGED) if "-sU" in o]
        assert len(udp_runs) == 2
        for options in udp_runs:
            assert option_value(options, "-p") == "53,111,123,2049,11211"

    async def test_port_scan_rate_never_drops_below_one_probe_per_second(self) -> None:
        backend = FakeBackend()
        backend.nmap_handler = everything_is_up
        limits = Limits(port_scan_pps=5, max_hosts_parallel=64, host_timeout_s=60)
        await scanner_for(backend, limits=limits).scan_host(targets("10.20.0.5")[0], TOP_100)
        (options, _), _ = backend.nmap_runs
        assert option_value(options, "--max-rate") == "1"
        assert option_value(options, "--host-timeout") == "60s"

    async def test_scan_types_follow_privileges(self) -> None:
        unprivileged = await self.all_runs(UNPRIVILEGED)
        assert not any({"-sS", "-sU", "-PE"} & set(options) for options, _ in unprivileged)
        assert sum("-sT" in options for options, _ in unprivileged) == 4
        privileged = await self.all_runs(PRIVILEGED)
        assert not any("-sT" in options for options, _ in privileged)
        assert sum("-sS" in options for options, _ in privileged) == 4
        assert sum("-sU" in options for options, _ in privileged) == 2
        assert sum("-PE" in options for options, _ in privileged) == 2

    async def test_port_specification_is_passed_on(self) -> None:
        runs = await self.all_runs(UNPRIVILEGED)
        assert option_value(runs[2][0], "--top-ports") == "100"
        assert option_value(runs[3][0], "-p") == "80"  # -sV: what the sweep found open
        assert option_value(runs[4][0], "-p") == "22,443"

    async def test_the_ports_of_the_sweep_are_kept(self) -> None:
        """What --top-ports stood for, not the open ports that -sV was then given."""
        backend = FakeBackend()

        def handler(command: NmapCommand, run_targets: tuple[str, ...]) -> ProcessResult:
            services = "80" if "-sV" in command.options else "22,80,443"
            info = (
                f'<scaninfo type="connect" protocol="tcp" numservices="3" services="{services}"/>'
            )
            done = everything_is_up(command, run_targets)
            return ok(done.stdout.replace(b"<host", info.encode() + b"<host", 1))

        backend.nmap_handler = handler
        scanner = scanner_for(backend)
        await scanner.discover(targets("10.20.0.5"))
        await scanner.scan_host(targets("10.20.0.5")[0], TOP_100)
        assert "-sV" in backend.nmap_runs[-1][0]
        assert scanner.tcp_ports == "22,80,443"

    @pytest.mark.parametrize("known", [True, False], ids=["list known", "list not known"])
    async def test_the_ports_of_the_checks_are_scanned_with_the_most_common(
        self, known: bool
    ) -> None:
        """--top-ports takes no other ports beside it, so both go into one list. When Nmap has
        not said which ports its most common are, those are scanned alone, and that is said."""
        backend = FakeBackend()
        backend.nmap_handler = everything_is_up
        guard = make_guard(["10.20.0.0/24"])
        scanner = NmapScanner(
            make_net(guard, backend),
            UNPRIVILEGED,
            LIMITS,
            exclusions(guard),
            top_ports=(22, 80, 443) if known else (),
        )
        await scanner.discover(targets("10.20.0.5", "10.20.0.6"))
        spec = parse_ports("top-3+checks").with_check_ports((6379, 80, 8096))
        for one in targets("10.20.0.5", "10.20.0.6"):
            await scanner.scan_host(one, spec)
        sweeps = [
            run for run, _ in backend.nmap_runs if "--stats-every" in run and "-sV" not in run
        ]
        assert len(sweeps) == 2
        for sweep in sweeps:
            if known:
                assert option_value(sweep, "-p") == "22,80,443,6379,8096"
                assert "--top-ports" not in sweep
            else:
                assert option_value(sweep, "--top-ports") == "3"
                assert "-p" not in sweep
        assert len(scanner.warnings) == (0 if known else 1)

    async def test_discovery_is_chunked(self) -> None:
        backend = FakeBackend()
        backend.nmap_handler = everything_is_up
        guard = make_guard(["10.20.0.0/22"])
        scanner = scanner_for(backend, guard=guard)
        wanted = [f"10.20.{i // 250}.{i % 250 + 1}" for i in range(600)]
        found = await scanner.discover(targets(*wanted, *wanted[:10]))
        assert sorted(found) == sorted(wanted)
        sizes = [len(run_targets) for _, run_targets in backend.nmap_runs]
        assert sizes == [DISCOVERY_CHUNK, DISCOVERY_CHUNK, 600 - 2 * DISCOVERY_CHUNK]
        scanned = [t for _, run_targets in backend.nmap_runs for t in run_targets]
        assert len(scanned) == len(set(scanned)) == 600


class TestNmapOutputIsNotTrusted:
    async def test_unexpected_host_in_discovery_is_dropped_and_audited(
        self, tmp_path: Path, logged: list[MutableMapping[str, Any]]
    ) -> None:
        backend = FakeBackend()

        def handler(command: NmapCommand, run_targets: tuple[str, ...]) -> ProcessResult:
            hosts = [host_element(t) for t in run_targets]
            # In scope but not asked for, out of scope, and excluded.
            hosts += [
                host_element("10.20.0.77"),
                host_element("8.8.8.8"),
                host_element("10.20.0.66"),
            ]
            return ok(nmap_xml(hosts))

        backend.nmap_handler = handler
        audit = AuditLog(tmp_path / "audit.jsonl")
        scanner = scanner_for(backend, audit=audit)
        found = await scanner.discover(targets("10.20.0.5", "10.20.0.8"))
        audit.close()

        assert found == {"10.20.0.5": "syn-ack", "10.20.0.8": "syn-ack"}
        events = audit_events(tmp_path / "audit.jsonl")
        (record,) = [e for e in events if e["event"] == "nmap_unexpected_host"]
        assert record["data"]["hosts"] == ["10.20.0.66", "10.20.0.77", "8.8.8.8"]
        assert record["data"]["requested"] == ["10.20.0.5", "10.20.0.8"]
        assert any("not asked for" in warning for warning in scanner.warnings)
        # The run is on record as failed: its answer about the hosts that
        # were asked for is kept but not trusted to be complete.
        (failed,) = [e for e in events if e["event"] == "nmap_run_failed"]
        assert failed["data"]["problem"] == "Nmap reported 3 host(s) that were not asked for"
        (entry,) = logged
        assert entry["log_level"] == "warning"
        assert "not asked for" in entry["problem"]
        # The run itself is on record with exactly the authorised targets.
        (start,) = [e for e in events if e["event"] == "nmap_start"]
        assert start["data"]["targets"] == ["10.20.0.5", "10.20.0.8"]
        assert "-n" in start["data"]["options"]

    async def test_unexpected_host_in_port_scan_is_dropped_and_audited(
        self, tmp_path: Path
    ) -> None:
        backend = FakeBackend()

        def handler(command: NmapCommand, run_targets: tuple[str, ...]) -> ProcessResult:
            body = f"<ports>{open_port(22, name='ssh')}</ports>"
            other = f"<ports>{open_port(3389, name='ms-wbt-server')}</ports>"
            return ok(
                nmap_xml(
                    [
                        host_element("10.20.0.77", reason="user-set", body=other),
                        host_element(run_targets[0], reason="user-set", body=body),
                    ]
                )
            )

        backend.nmap_handler = handler
        audit = AuditLog(tmp_path / "audit.jsonl")
        host = await scanner_for(backend, audit=audit).scan_host(targets("10.20.0.5")[0], TOP_100)
        audit.close()

        assert host.address == "10.20.0.5"
        assert [s.port for s in host.services] == [22]
        assert not host.complete
        assert host.note.startswith("TCP scan: Nmap reported 1 host(s) that were not asked for")
        events = audit_events(tmp_path / "audit.jsonl")
        records = [e for e in events if e["event"] == "nmap_unexpected_host"]
        assert [r["data"]["hosts"] for r in records] == [["10.20.0.77"]] * 2  # sweep and -sV

    async def test_another_hosts_ports_are_not_attributed_to_the_target(self) -> None:
        backend = FakeBackend()
        body = f"<ports>{open_port(3389)}</ports>"
        backend.nmap_handler = lambda command, run_targets: ok(
            nmap_xml([host_element("10.20.0.77", reason="user-set", body=body)])
        )
        host = await scanner_for(backend).scan_host(targets("10.20.0.5")[0], TOP_100)
        assert host.address == "10.20.0.5"
        assert host.services == ()
        # Nmap counted one host as scanned, but it was the wrong one. With
        # --open that must not read as "the target has no open ports".
        assert not host.complete
        assert "not asked for" in host.note

    async def test_requested_but_denied_hosts_in_the_output_are_dropped_and_audited(
        self, tmp_path: Path
    ) -> None:
        # The scanner asks for four addresses and the guard lets one through.
        # A misbehaving Nmap that reports on all four is believed about that
        # one only: "was requested" is not "was authorised".
        requested = ["10.20.0.5", "10.20.0.66", "8.8.8.8", "127.0.0.1"]
        backend = FakeBackend()
        backend.nmap_handler = lambda command, run_targets: ok(
            nmap_xml(host_element(address) for address in requested)
        )
        decisions: list[ScopeDecision] = []
        guard = make_guard(INCLUDE, EXCLUDE, decisions=decisions)
        audit = AuditLog(tmp_path / "audit.jsonl")
        scanner = scanner_for(backend, guard=guard, audit=audit)
        found = await scanner.discover(targets(*requested))
        audit.close()

        assert [run_targets for _, run_targets in backend.nmap_runs] == [("10.20.0.5",)]
        assert found == {"10.20.0.5": "syn-ack"}
        events = audit_events(tmp_path / "audit.jsonl")
        (record,) = [e for e in events if e["event"] == "nmap_unexpected_host"]
        assert record["data"]["hosts"] == ["10.20.0.66", "127.0.0.1", "8.8.8.8"]
        assert record["data"]["requested"] == ["10.20.0.5"]
        assert any("3 host(s) that were not asked for" in w for w in scanner.warnings)
        # Working out what Nmap may report on puts the same question to the
        # guard again; that must not be recorded as a second decision.
        assert sorted(d.target for d in decisions) == sorted(requested)

    async def test_discovery_output_naming_only_other_hosts_is_a_failure(self) -> None:
        backend = FakeBackend()
        backend.nmap_handler = lambda command, run_targets: ok(
            nmap_xml([host_element("10.20.0.77"), host_element("10.20.0.66")])
        )
        # Not {}: that would say "no host is up" on the word of output that
        # was about other hosts.
        with pytest.raises(NmapRunError, match="not asked for"):
            await scanner_for(backend).discover(targets("10.20.0.5"))

    async def test_the_scanner_does_not_judge_the_time_window_itself(self) -> None:
        # What Nmap may report on is a question of scope. Whether a run may
        # start is run_nmap's decision alone: if the scanner read the clock
        # too, the two could disagree at the moment the window opens, Nmap
        # would run, and every result would be discarded as "not asked for".
        readings = [WINDOW_START - timedelta(seconds=1)]
        loaded_guard = make_guard(INCLUDE, EXCLUDE)
        guard = ScopeGuard(
            loaded_guard.engagement,
            loaded_guard.engagement_sha256,
            # Closed at the first reading, open at every later one.
            clock=lambda: readings.pop() if readings else WINDOW_START,
        )
        backend = FakeBackend()
        backend.nmap_handler = everything_is_up
        scanner = scanner_for(backend, guard=guard)
        assert len(readings) == 1  # nothing has looked at the clock yet
        with pytest.raises(OutOfScopeError) as excinfo:
            await scanner.discover(targets("10.20.0.5"))
        assert excinfo.value.decision.reason is Reason.DENIED_WINDOW_NOT_STARTED
        assert backend.nmap_runs == []
        # The next attempt is inside the window and is believed in full.
        assert await scanner.discover(targets("10.20.0.5")) == {"10.20.0.5": "syn-ack"}
        assert scanner.warnings == ()

    async def test_target_reported_down_by_a_port_scan_is_incomplete(self) -> None:
        # With -Pn every target is "up" by definition. Any other state means
        # the ports were not scanned, so an empty port list proves nothing.
        backend = FakeBackend()
        backend.nmap_handler = lambda command, run_targets: ok(
            nmap_xml([host_element(run_targets[0], state="down", reason="no-response")], up=1)
        )
        host = await scanner_for(backend).scan_host(targets("10.20.0.5")[0], TOP_100)
        assert host.services == ()
        assert not host.complete
        assert host.note == "TCP scan: Nmap reported the host as down"

    async def test_down_hosts_are_not_reported_up(self) -> None:
        backend = FakeBackend()
        backend.nmap_handler = lambda command, run_targets: ok(
            (FIXTURES / "discovery.xml").read_bytes()
        )
        found = await scanner_for(backend).discover(
            targets("10.20.0.1", "10.20.0.5", "10.20.0.8", "10.20.0.9", "10.20.0.20")
        )
        assert found == {"10.20.0.5": "echo-reply", "10.20.0.8": "syn-ack", "10.20.0.20": "reset"}

    async def test_parser_warnings_go_to_the_audit_log(self, tmp_path: Path) -> None:
        backend = FakeBackend()
        body = f"<ports>{open_port(70000)}{open_port(80)}</ports>"
        backend.nmap_handler = lambda command, run_targets: ok(
            nmap_xml([host_element(run_targets[0], reason="user-set", body=body)])
        )
        audit = AuditLog(tmp_path / "audit.jsonl")
        host = await scanner_for(backend, audit=audit).scan_host(targets("10.20.0.5")[0], TOP_100)
        audit.close()
        assert [s.port for s in host.services] == [80]
        events = [e for e in audit_events(tmp_path / "audit.jsonl") if "warnings" in e["data"]]
        assert events
        assert events[0]["event"] == "nmap_output_warnings"


class TestScanHostResults:
    async def scan(
        self,
        handler: Handler,
        *,
        info: NmapInfo = UNPRIVILEGED,
        target: ScanTarget | None = None,
    ) -> tuple[Host, FakeBackend]:
        backend = FakeBackend()
        backend.nmap_handler = handler
        scanner = scanner_for(backend, info=info)
        host = await scanner.scan_host(target or targets("10.20.0.5")[0], TOP_100)
        return host, backend

    async def test_services_from_the_tcp_fixture(self) -> None:
        host, _ = await self.scan(lambda c, t: ok((FIXTURES / "ports_tcp.xml").read_bytes()))
        assert host.engine == "nmap"
        assert host.complete
        assert host.note == ""
        assert host.up_reason == "user-set"
        assert [(s.proto, s.port) for s in host.services] == [
            ("tcp", 22),
            ("tcp", 80),
            ("tcp", 443),
            ("tcp", 6379),
            ("tcp", 8009),
        ]
        assert host.services[2].tls

    async def test_tcp_and_udp_results_are_merged_when_privileged(self) -> None:
        def handler(command: NmapCommand, run_targets: tuple[str, ...]) -> ProcessResult:
            name = "udp.xml" if "-sU" in command.options else "ports_tcp.xml"
            return ok((FIXTURES / name).read_bytes())

        host, backend = await self.scan(handler, info=PRIVILEGED)
        assert len(backend.nmap_runs) == 3
        assert "-sS" in backend.nmap_runs[0][0]
        assert {"-sS", "-sV"} <= set(backend.nmap_runs[1][0])
        assert "-sU" in backend.nmap_runs[2][0]
        assert host.complete
        assert [(s.proto, s.port, s.state) for s in host.services] == [
            ("tcp", 22, "open"),
            ("tcp", 80, "open"),
            ("tcp", 443, "open"),
            ("tcp", 6379, "open"),
            ("tcp", 8009, "open"),
            ("udp", 53, "open"),
            ("udp", 123, "open"),
            ("udp", 11211, "open|filtered"),
        ]
        assert host.udp_ports == UDP_PORTS  # a UDP service that is gone was looked for

    async def test_output_is_parsed_off_the_event_loop(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A host that answers on every port produces tens of megabytes of
        # XML, and parsing it takes seconds. On the event loop that would
        # stall Ctrl+C, the time-window check and every other host's scan.
        loop_thread = threading.get_ident()
        parsed_on: list[int] = []

        def recording_parse(data: bytes) -> NmapRun:
            parsed_on.append(threading.get_ident())
            return parse_nmap_xml(data)

        monkeypatch.setattr(nmap_scanner, "parse_nmap_xml", recording_parse)
        host, _ = await self.scan(everything_is_up, info=PRIVILEGED)
        assert host.complete
        assert len(parsed_on) == 3  # the sweep, service detection and the UDP run
        assert loop_thread not in parsed_on

    async def test_wsl_as_root_runs_a_connect_scan_and_no_udp_scan(self) -> None:
        host, backend = await self.scan(everything_is_up, info=WSL_ROOT)
        assert len(backend.nmap_runs) == 2
        for options, _ in backend.nmap_runs:
            assert "-sT" in options
            assert not {"-sS", "-sU"} & set(options)
        assert host.complete  # leaving out UDP is the engine's design, not a failure
        assert host.udp_ports == ()

    async def test_unprivileged_runs_no_udp_scan(self) -> None:
        _, backend = await self.scan(everything_is_up)
        assert len(backend.nmap_runs) == 2
        assert not any("-sU" in options for options, _ in backend.nmap_runs)

    async def test_a_run_only_contributes_ports_of_its_own_protocol(self) -> None:
        body = f"<ports>{open_port(80)}{open_port(53, 'udp')}</ports>"
        host, _ = await self.scan(
            lambda c, t: ok(nmap_xml([host_element(t[0], reason="user-set", body=body)]))
        )
        assert [(s.proto, s.port) for s in host.services] == [("tcp", 80)]

    async def test_hostname_and_discovery_reason_are_carried_over(self) -> None:
        backend = FakeBackend()
        backend.nmap_handler = everything_is_up
        scanner = scanner_for(backend)
        target = ScanTarget(normalize_ip("10.20.0.5"), "www.lab.test")
        await scanner.discover([target])
        host = await scanner.scan_host(target, TOP_100)
        assert host.hostnames == ("www.lab.test",)
        assert host.up_reason == "syn-ack"  # not the "user-set" of the -Pn port scan

    async def test_hostnames_reported_by_nmap_are_added(self) -> None:
        def handler(command: NmapCommand, run_targets: tuple[str, ...]) -> ProcessResult:
            return ok((FIXTURES / "ports_ipv6.xml").read_bytes())

        target = ScanTarget(normalize_ip("fd00:20::10"), "files.lab.test")
        host, backend = await self.scan(handler, target=target)
        assert host.address == "fd00:20::10"
        assert host.hostnames == ("files.lab.test",)
        assert "-6" in backend.nmap_runs[0][0]
        assert [s.port for s in host.services] == [22, 443]

    async def test_no_open_ports_is_a_complete_result(self) -> None:
        # With --open, Nmap prints no <host> for a host without open ports.
        host, _ = await self.scan(lambda c, t: ok((FIXTURES / "no_open_ports.xml").read_bytes()))
        assert host.address == "10.20.0.5"
        assert host.services == ()
        assert host.complete
        assert host.note == ""

    async def test_host_not_scanned_at_all_is_incomplete(self) -> None:
        # E.g. Nmap skipped the target; nothing was counted as scanned.
        host, _ = await self.scan(lambda c, t: ok(nmap_xml([], up=0, total=0)))
        assert host.services == ()
        assert not host.complete
        assert "missing from the Nmap output" in host.note

    async def test_host_missing_from_udp_output_is_incomplete(self) -> None:
        def handler(command: NmapCommand, run_targets: tuple[str, ...]) -> ProcessResult:
            if "-sU" in command.options:
                return ok(nmap_xml([], up=1, total=1))  # no --open here: the host must appear
            return everything_is_up(command, run_targets)

        host, _ = await self.scan(handler, info=PRIVILEGED)
        assert [(s.proto, s.port) for s in host.services] == [("tcp", 80)]
        assert not host.complete
        assert host.note.startswith("UDP scan: host is missing")

    async def test_host_timeout_is_incomplete(self) -> None:
        def handler(command: NmapCommand, run_targets: tuple[str, ...]) -> ProcessResult:
            xml = (FIXTURES / "host_timeout.xml").read_bytes()
            return ok(xml.replace(b"10.20.0.9", run_targets[0].encode()))

        host, _ = await self.scan(handler)
        assert not host.complete
        assert "host timeout of 900 s" in host.note
        assert host.services == ()

    async def test_non_zero_exit_is_incomplete_but_keeps_what_was_found(self) -> None:
        def handler(command: NmapCommand, run_targets: tuple[str, ...]) -> ProcessResult:
            result = everything_is_up(command, run_targets)
            return ProcessResult(1, result.stdout, b"QUITTING!\n")

        host, _ = await self.scan(handler)
        assert not host.complete
        assert host.note == (
            "TCP scan: Nmap exited with status 1; service detection: Nmap exited with status 1"
        )
        assert [s.port for s in host.services] == [80]

    async def test_non_zero_exit_without_output(self) -> None:
        stderr = b"nmap: unrecognized option '--max-rate'\x1b[31m\nQUITTING!\n" + b"A" * 5000
        host, _ = await self.scan(lambda c, t: ProcessResult(255, b"", stderr))
        assert not host.complete
        assert host.note.startswith("TCP scan: Nmap exited with status 255: ")
        assert "unrecognized option" in host.note
        assert "\x1b" not in host.note
        assert "\n" not in host.note
        assert len(host.note) <= 300
        assert host.services == ()

    async def test_default_fake_backend_failure_does_not_raise(self) -> None:
        backend = FakeBackend()  # no handler: exit status 1, no output
        host = await scanner_for(backend).scan_host(targets("10.20.0.5")[0], TOP_100)
        assert not host.complete
        assert host.address == "10.20.0.5"

    async def test_run_timeout_is_incomplete_and_does_not_raise(self) -> None:
        def handler(command: NmapCommand, run_targets: tuple[str, ...]) -> ProcessResult:
            raise TimeoutError

        host, backend = await self.scan(handler, info=PRIVILEGED)
        assert not host.complete
        assert "did not finish within 960 s" in host.note
        assert host.note.startswith("TCP scan: ")
        assert "UDP scan: " in host.note
        assert len(backend.nmap_runs) == 2

    async def test_nmap_that_cannot_be_started_does_not_raise(self) -> None:
        def handler(command: NmapCommand, run_targets: tuple[str, ...]) -> ProcessResult:
            raise FileNotFoundError(2, "No such file or directory", command.executable)

        host, _ = await self.scan(handler)
        assert not host.complete
        assert "could not be started" in host.note

    async def test_truncated_output_is_incomplete(self) -> None:
        def handler(command: NmapCommand, run_targets: tuple[str, ...]) -> ProcessResult:
            return ok(everything_is_up(command, run_targets).stdout[:-30])

        host, _ = await self.scan(handler)
        assert not host.complete
        assert "incomplete" in host.note
        assert [s.port for s in host.services] == [80]

    @pytest.mark.parametrize(
        "stdout",
        [b"", b"Starting Nmap 7.95\n", b"<html/>", b"\xff\xfe\x00", b"<nmaprun"],
    )
    async def test_unusable_output_is_incomplete(self, stdout: bytes) -> None:
        host, _ = await self.scan(lambda c, t: ok(stdout))
        assert not host.complete
        assert host.note.startswith("TCP scan: ")
        assert host.services == ()

    async def test_nmap_error_exit_in_the_xml_is_incomplete(self) -> None:
        xml = (
            b'<?xml version="1.0"?><nmaprun scanner="nmap" version="7.95" xmloutputversion="1.05">'
            b'<runstats><finished time="1" elapsed="0" exit="error" errormsg="route failure"/>'
            b'<hosts up="0" down="0" total="0"/></runstats></nmaprun>'
        )
        host, _ = await self.scan(lambda c, t: ok(xml))
        assert not host.complete
        assert host.note == "TCP scan: Nmap reported an error: route failure"


def detection_run(result: Handler) -> Handler:
    """A sweep that finds 22 and 80 open; ``result`` answers the -sV run."""

    def handler(command: NmapCommand, run_targets: tuple[str, ...]) -> ProcessResult:
        if "-sV" in command.options:
            return result(command, run_targets)
        body = f"<ports>{open_port(22, name='ssh')}{open_port(80)}</ports>"
        return ok(nmap_xml([host_element(run_targets[0], reason="user-set", body=body)]))

    return handler


class TestServiceDetection:
    """The -sV run after the sweep, on the open ports alone."""

    async def scan(self, handler: Handler, ports: PortSpec = TOP_100) -> tuple[Host, FakeBackend]:
        backend = FakeBackend()
        backend.nmap_handler = handler
        host = await scanner_for(backend).scan_host(targets("10.20.0.5")[0], ports)
        return host, backend

    def test_the_sweep_is_as_wide_as_the_connect_engine(self) -> None:
        assert nmap_scanner.SWEEP_PARALLELISM == MAX_PORT_WORKERS

    async def test_no_open_port_means_no_detection_run(self) -> None:
        host, backend = await self.scan(
            lambda c, t: ok((FIXTURES / "no_open_ports.xml").read_bytes())
        )
        assert len(backend.nmap_runs) == 1
        assert host.complete

    async def test_its_services_replace_the_sweeps(self) -> None:
        def detected(command: NmapCommand, run_targets: tuple[str, ...]) -> ProcessResult:
            # 80 closed meanwhile (--open leaves it out), 3389 nobody asked about.
            body = f"<ports>{open_port(22, name='telnet')}{open_port(3389)}</ports>"
            return ok(nmap_xml([host_element(run_targets[0], reason="user-set", body=body)]))

        host, backend = await self.scan(detection_run(detected))
        assert option_value(backend.nmap_runs[1][0], "-p") == "22,80"
        assert [(s.port, s.name) for s in host.services] == [(22, "telnet"), (80, "http")]
        assert host.complete

    async def test_a_failed_run_keeps_the_open_ports(self) -> None:
        def timed_out(command: NmapCommand, run_targets: tuple[str, ...]) -> ProcessResult:
            xml = (FIXTURES / "host_timeout.xml").read_bytes()
            return ok(xml.replace(b"10.20.0.9", run_targets[0].encode()))

        def killed(command: NmapCommand, run_targets: tuple[str, ...]) -> ProcessResult:
            raise TimeoutError

        for result, note in ((timed_out, "gave up"), (killed, "did not finish")):
            host, _ = await self.scan(detection_run(result))
            assert [(s.port, s.name) for s in host.services] == [(22, "ssh"), (80, "http")]
            assert not host.complete
            assert host.note.startswith("service detection: ")
            assert note in host.note

    async def test_more_scattered_ports_than_fit_a_command_line(self) -> None:
        body = "<ports>" + "".join(open_port(p) for p in range(1, 10_001, 2)) + "</ports>"
        host, backend = await self.scan(
            lambda c, t: ok(nmap_xml([host_element(t[0], reason="user-set", body=body)])),
            parse_ports("1-10000"),
        )
        assert len(host.services) == 5000
        assert option_value(backend.nmap_runs[1][0], "-p") == "1-10000"


class TestDiscoveryFailures:
    async def test_total_failure_is_an_error_not_an_empty_result(self) -> None:
        backend = FakeBackend()  # every run exits with status 1 and prints nothing
        scanner = scanner_for(backend)
        with pytest.raises(NmapRunError, match="host discovery failed"):
            await scanner.discover(targets("10.20.0.5", "fd00:20::10"))
        assert len(backend.nmap_runs) == 2

    async def test_one_failed_family_does_not_hide_the_other(self, tmp_path: Path) -> None:
        def handler(command: NmapCommand, run_targets: tuple[str, ...]) -> ProcessResult:
            if "-6" in command.options:
                return ProcessResult(1, b"", b"failed to determine route to fd00:20::10\n")
            return everything_is_up(command, run_targets)

        backend = FakeBackend()
        backend.nmap_handler = handler
        audit = AuditLog(tmp_path / "audit.jsonl")
        scanner = scanner_for(backend, audit=audit)
        found = await scanner.discover(targets("10.20.0.5", "fd00:20::10"))
        audit.close()
        assert found == {"10.20.0.5": "syn-ack"}
        (warning,) = scanner.warnings
        assert warning.startswith(
            "host discovery (IPv6) of 1 address(es): Nmap exited with status 1"
        )
        (record,) = [
            e for e in audit_events(tmp_path / "audit.jsonl") if e["event"] == "nmap_run_failed"
        ]
        assert record["data"]["targets"] == ["fd00:20::10"]

    async def test_timeout_of_one_chunk_keeps_the_others(self) -> None:
        calls = 0

        def handler(command: NmapCommand, run_targets: tuple[str, ...]) -> ProcessResult:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise TimeoutError
            return everything_is_up(command, run_targets)

        backend = FakeBackend()
        backend.nmap_handler = handler
        scanner = scanner_for(backend, guard=make_guard(["10.20.0.0/22"]))
        wanted = [f"10.20.{i // 250}.{i % 250 + 1}" for i in range(300)]
        found = await scanner.discover(targets(*wanted))
        assert sorted(found) == sorted(wanted[DISCOVERY_CHUNK:])
        assert len(scanner.warnings) == 1

    async def test_no_hosts_up_is_a_normal_result(self) -> None:
        backend = FakeBackend()
        backend.nmap_handler = lambda command, run_targets: ok(
            nmap_xml([], up=0, total=len(run_targets))
        )
        scanner = scanner_for(backend)
        assert await scanner.discover(targets("10.20.0.5", "10.20.0.8")) == {}
        assert scanner.warnings == ()

    async def test_no_targets_runs_nothing(self) -> None:
        backend = FakeBackend()
        assert await scanner_for(backend).discover([]) == {}
        assert backend.nmap_runs == []


class TestPortProgress:
    async def test_a_privileged_scan_counts_tcp_and_udp_ports(self) -> None:
        backend = FakeBackend()
        backend.nmap_handler = everything_is_up
        seen: list[tuple[int, int]] = []
        await scanner_for(backend, info=PRIVILEGED).scan_host(
            targets("10.20.0.5")[0], TOP_100, progress=lambda d, t: seen.append((d, t))
        )
        # The fake's XML has no progress lines: each run counts when it ends.
        assert seen == [(0, 105), (100, 105), (105, 105)]


class TestPortRate:
    async def test_the_plans_rate_per_host_is_used(self) -> None:
        backend = FakeBackend()
        backend.nmap_handler = everything_is_up
        guard = make_guard(INCLUDE, EXCLUDE)
        scanner = NmapScanner(
            make_net(guard, backend), UNPRIVILEGED, LIMITS, exclusions(guard), port_rate=300
        )
        await scanner.scan_host(targets("10.20.0.5")[0], TOP_100)
        (options, _), *_ = backend.nmap_runs
        assert option_value(options, "--max-rate") == "300"

    async def test_the_budget_is_shared_by_the_hosts_that_are_up(self) -> None:
        backend = FakeBackend()
        backend.nmap_handler = everything_is_up
        guard = make_guard(INCLUDE, EXCLUDE)
        scanner = NmapScanner(
            make_net(guard, backend), PRIVILEGED, LIMITS, exclusions(guard), port_rate=30
        )
        for hosts, rate in ((1, "300"), (3, "100"), (10, "30"), (200, "30")):
            backend.nmap_runs.clear()
            assert scanner.share_port_budget(hosts) == float(rate)
            await scanner.scan_host(targets("10.20.0.5")[0], TOP_100)
            assert len(backend.nmap_runs) == 3  # sweep, service detection and UDP
            for options, _ in backend.nmap_runs:
                assert option_value(options, "--max-rate") == rate

    async def test_without_it_the_budget_is_split_over_the_maximum(self) -> None:
        backend = FakeBackend()
        backend.nmap_handler = everything_is_up
        await scanner_for(backend).scan_host(targets("10.20.0.5")[0], TOP_100)
        (options, _), *_ = backend.nmap_runs
        assert option_value(options, "--max-rate") == "30"
