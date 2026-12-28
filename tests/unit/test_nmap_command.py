"""Nmap command lines come from a fixed allow-list and can never carry evasion options."""

from __future__ import annotations

import ipaddress
import shutil
import sys
from collections.abc import Iterator, Sequence
from pathlib import Path

import pytest

from sussus.discovery.nmap_scanner import top_port_numbers
from sussus.net import nmap
from sussus.net.backend import NmapCommand
from sussus.net.nmap import (
    ALLOWED_OPTION_PREFIXES,
    ALLOWED_OPTIONS,
    DISCOVERY_TCP_PORTS,
    FORBIDDEN_OPTIONS,
    UDP_PORTS,
    NmapInfo,
    NmapOptionError,
    build_command,
    check_options,
    find_nmap,
    format_port_list,
    locate_script_db,
    option_names,
    parse_nmap_version,
    parse_script_db,
    validate_nse_scripts,
)
from sussus.scan.plan import PortSpec, parse_ports
from sussus.scope.addresses import IPNetwork

# The list from the task description, kept here independently of the module
# so that deleting an entry from FORBIDDEN_OPTIONS does not weaken the test.
NEVER_EMITTED = (
    "-f",
    "--mtu",
    "-D",
    "-S",
    "-g",
    "--source-port",
    "--data",
    "--data-string",
    "--data-length",
    "--spoof-mac",
    "--badsum",
    "--proxies",
    "--ttl",
    "--ip-options",
    "-sI",
    "-b",
    "-sC",
    "-A",
    "-O",
    "-T4",
    "-T5",
    "--min-rate",
    "--script-args",
    "--randomize-hosts",
    "-iR",
    "-iL",
)

SCRIPT_DB = """\
Entry { filename = "ftp-anon.nse", categories = { "auth", "default", "safe", } }
Entry { filename = "ftp-brute.nse", categories = { "brute", "intrusive", } }
Entry { filename = "http-shellshock.nse", categories = { "exploit", "intrusive", "vuln", } }
Entry { filename = "http-slowloris.nse", categories = { "dos", "intrusive", } }
Entry { filename = "http-open-proxy.nse", categories = { "discovery", "external", "safe", } }
Entry { filename = "dns-fuzz.nse", categories = { "fuzzer", "intrusive", } }
Entry { filename = "broadcast-ping.nse", categories = { "broadcast", "discovery", "safe", } }
Entry { filename = "smtp-strangeport.nse", categories = { "malware", "safe", } }
Entry { filename = "smb-vuln-ms17-010.nse", categories = { "safe", "vuln", } }
Entry { filename = "snmp-info.nse", categories = { "default", "version", "safe", } }
Entry { filename = "ssh2-enum-algos.nse", categories = { "discovery", "safe", } }
Entry { filename = "http-robots.txt.nse", categories = { "default", "discovery", "safe", } }
Entry { filename = "unsafe-and-safe.nse", categories = { "exploit", "safe", } }
Entry { filename = "uncategorised.nse", categories = { "discovery", } }
"""

UNPRIVILEGED = NmapInfo("/usr/bin/nmap", (7, 95), "7.95", privileged=False)
PRIVILEGED = NmapInfo("/usr/bin/nmap", (7, 95), "7.95", privileged=True)
WSL_ROOT = NmapInfo("/usr/bin/nmap", (7, 95), "7.95", privileged=True, wsl=True)
TOP_1000 = parse_ports("top-1000")
# The options every command carries; check_options accepts this list as it is.
BASE_OPTIONS = ("-n", "-oX", "-", "-T3", "--max-rate", "10", "--max-retries", "2")
MODES: tuple[nmap.NmapMode, ...] = ("discovery", "sweep", "ports", "udp")
EXCLUSIONS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("10.20.0.1/32"),
    ipaddress.ip_network("10.20.0.200/29"),
    ipaddress.ip_network("fd00:20::dead/128"),
)


def build(
    info: NmapInfo = UNPRIVILEGED,
    *,
    mode: nmap.NmapMode = "ports",
    ports: PortSpec | None = TOP_1000,
    ipv6: bool = False,
    max_rate: float = 30,
    host_timeout_s: float = 900,
    exclude_networks: Sequence[IPNetwork] = (),
    scripts: Sequence[str] = (),
    max_parallelism: int | None = None,
) -> NmapCommand:
    return build_command(
        info,
        mode=mode,
        ports=ports if mode in ("sweep", "ports", "scripts") else None,
        ipv6=ipv6,
        max_rate=max_rate,
        host_timeout_s=host_timeout_s,
        exclude_networks=exclude_networks,
        scripts=scripts,
        max_parallelism=max_parallelism,
    )


def value_of(command: NmapCommand, option: str) -> str:
    options = command.options
    assert options.count(option) == 1, f"{option} must appear exactly once"
    return options[options.index(option) + 1]


def all_commands() -> Iterator[tuple[str, NmapCommand]]:
    """Every mode, privileged and not, IPv4 and IPv6, with and without exclusions."""
    for info in (UNPRIVILEGED, PRIVILEGED):
        for ipv6 in (False, True):
            for exclude in ((), EXCLUSIONS):
                for mode in MODES:
                    if mode == "udp" and not info.privileged:
                        continue
                    label = f"{mode} privileged={info.privileged} ipv6={ipv6} excl={bool(exclude)}"
                    yield (
                        label,
                        build(info, mode=mode, ipv6=ipv6, exclude_networks=exclude),
                    )
    yield "explicit ports", build(ports=parse_ports("22,80,443,8000-8100"))
    yield "all ports", build(ports=parse_ports("1-65535"))
    yield "ports with a parallelism cap", build(max_parallelism=2)
    yield "udp with a parallelism cap", build(PRIVILEGED, mode="udp", max_parallelism=16)


def option_tokens(options: Sequence[str]) -> list[str]:
    """Tokens that are options rather than values, found without the module's help."""
    return [token for token in options if token.startswith("-") and token != "-"]


class TestAllowList:
    def test_every_emitted_option_is_on_the_allow_list(self) -> None:
        seen: set[str] = set()
        for label, command in all_commands():
            for token in option_tokens(command.options):
                allowed = token in ALLOWED_OPTIONS or any(
                    token.startswith(prefix) for prefix in ALLOWED_OPTION_PREFIXES
                )
                assert allowed, f"{label}: {token} is not allow-listed"
                seen.add(token)
            check_options(command.options)
        assert len(seen) > 10  # the loop really did look at commands

    def test_no_evasion_or_exploitation_option_is_ever_emitted(self) -> None:
        for label, command in all_commands():
            for token in option_tokens(command.options):
                for forbidden in NEVER_EMITTED:
                    assert not token.startswith(forbidden), f"{label}: emitted {token}"

    def test_module_forbidden_list_covers_the_required_options(self) -> None:
        assert set(NEVER_EMITTED) <= set(FORBIDDEN_OPTIONS)
        assert not set(FORBIDDEN_OPTIONS) & ALLOWED_OPTIONS

    def test_timing_is_always_t3_and_never_faster(self) -> None:
        for label, command in all_commands():
            timing = [t for t in command.options if t.startswith("-T")]
            assert timing == ["-T3"], label

    def test_mandatory_options_in_every_command(self) -> None:
        for label, command in all_commands():
            options = command.options
            assert "-n" in options, label
            assert value_of(command, "-oX") == "-", label
            assert value_of(command, "--max-rate") == "30", label
            assert value_of(command, "--max-retries") == "2", label
            assert ("-6" in options) == ("ipv6=True" in label), label

    def test_executable_comes_from_nmap_info_and_targets_are_absent(self) -> None:
        command = build(NmapInfo("/opt/nmap/bin/nmap", (7, 95), "7.95", privileged=False))
        assert command.executable == "/opt/nmap/bin/nmap"
        # Every positional token is the value of an option; nothing is a target.
        assert len(option_names(command.options)) + sum(
            1 for name in option_names(command.options) if name in nmap.ALLOWED_VALUE_OPTIONS
        ) == len(command.options)

    @pytest.mark.parametrize(
        "options",
        [
            ["-n", "-oX", "-", "-T3", "--max-rate", "10", "--max-retries", "2", "-f"],
            ["-n", "-oX", "-", "-T4", "--max-rate", "10", "--max-retries", "2"],
            ["-n", "-oX", "-", "-T3", "--max-rate", "10", "--max-retries", "2", "-D", "10.0.0.1"],
            ["-n", "-oX", "-", "-T3", "--max-rate", "10", "--max-retries", "2", "-Ddecoy"],
            ["-n", "-oX", "-", "-T3", "--max-rate", "10", "--max-retries", "2", "-sC"],
            ["-n", "-oX", "-", "-T3", "--max-rate", "10", "--max-retries", "2", "-A"],
            [
                "-n",
                "-oX",
                "-",
                "-T3",
                "--max-rate",
                "10",
                "--max-retries",
                "2",
                "--script-args",
                "x",
            ],
            [
                "-n",
                "-oX",
                "-",
                "-T3",
                "--max-rate",
                "10",
                "--max-retries",
                "2",
                "--script",
                "vuln*",
            ],
            ["-n", "-oX", "-", "-T3", "--max-rate", "10", "--max-retries", "2", "--min-rate", "9"],
            ["-n", "-oX", "-", "-T3", "--max-rate", "10", "--max-retries", "2", "-iL", "t.txt"],
            ["-n", "-oX", "out.xml", "-T3", "--max-rate", "10", "--max-retries", "2"],
            ["-n", "-oX", "-", "-T3", "--max-rate", "10", "--max-retries", "9"],
            ["-n", "-oX", "-", "-T3", "--max-rate", "10", "--max-retries", "2", "10.20.0.5"],
            ["-n", "-oX", "-", "-T3", "--max-rate", "10", "--max-retries", "2", "-PS22;id"],
            ["-n", "-oX", "-", "-T3", "--max-rate", "10", "--max-retries", "2", "-sS", "-sS"],
            [*BASE_OPTIONS, "--min-parallelism", "50"],
            [*BASE_OPTIONS, "--max-parallelism", "0"],
            [*BASE_OPTIONS, "--max-parallelism", "1000"],
            [*BASE_OPTIONS, "--max-parallelism", "2", "--max-parallelism", "90"],
            [*BASE_OPTIONS, "--max-parallelism"],
            ["-oX", "-", "-T3", "--max-rate", "10", "--max-retries", "2"],  # no -n
            ["-n", "-oX", "-", "-T3", "--max-retries", "2"],  # no rate limit
            ["-n", "-oX", "-", "-T3", "--max-rate"],  # value missing
        ],
    )
    def test_check_options_rejects_anything_else(self, options: list[str]) -> None:
        with pytest.raises(NmapOptionError):
            check_options(options)


class TestModes:
    def test_discovery_unprivileged(self) -> None:
        options = build(mode="discovery").options
        assert "-sn" in options
        assert "-PS" + ",".join(map(str, DISCOVERY_TCP_PORTS)) in options
        # ICMP needs raw sockets, and discovery must not be skipped.
        assert "-PE" not in options
        assert "-Pn" not in options
        assert not {"-sS", "-sT", "-sU", "-sV", "-p", "--top-ports"} & set(options)

    def test_discovery_privileged_adds_icmp_echo(self) -> None:
        options = build(PRIVILEGED, mode="discovery").options
        assert "-sn" in options
        assert "-PE" in options
        assert "-Pn" not in options

    def test_ports_unprivileged_uses_connect_scan(self) -> None:
        command = build()
        options = command.options
        assert "-sT" in options
        assert "-sS" not in options
        assert {"-Pn", "-sV", "--open"} <= set(options)
        assert value_of(command, "--host-timeout") == "900s"
        assert value_of(command, "--top-ports") == "1000"
        # Default version intensity for TCP.
        assert "--version-intensity" not in options
        assert "-sn" not in options

    @pytest.mark.parametrize("mode", ["discovery", "ports"])
    def test_unprivileged_runs_tell_nmap_so(self, mode: nmap.NmapMode) -> None:
        # Nmap assumes raw sockets on Windows (NmapOps.cc sets isr00t on WIN32)
        # and with Npcap would send raw SYN probes and an ARP sweep; nmap.cc
        # clears isr00t for --unprivileged.
        assert "--unprivileged" in build(UNPRIVILEGED, mode=mode).options
        assert "--unprivileged" not in build(PRIVILEGED, mode=mode).options

    def test_ports_privileged_uses_syn_scan(self) -> None:
        options = build(PRIVILEGED).options
        assert "-sS" in options
        assert "-sT" not in options

    def test_udp_needs_privileges(self) -> None:
        with pytest.raises(NmapOptionError, match="raw sockets"):
            build(UNPRIVILEGED, mode="udp")

    def test_udp_privileged(self) -> None:
        command = build(PRIVILEGED, mode="udp")
        options = command.options
        assert {"-Pn", "-sU", "-sV"} <= set(options)
        assert value_of(command, "--version-intensity") == "2"
        assert value_of(command, "-p") == "53,111,123,2049,11211"
        assert not {"-sS", "-sT", "--top-ports"} & set(options)

    def test_only_port_scans_report_progress(self) -> None:
        assert value_of(build(), "--stats-every") == "2s"
        assert value_of(build(PRIVILEGED, mode="udp"), "--stats-every") == "2s"
        assert "--stats-every" not in build(mode="discovery", ports=None).options

    def test_udp_list_leaves_out_snmp(self) -> None:
        # Nmap registers the probe "SNMPv1public" to port 161 and sends it
        # both as the UDP scan's payload (7.94 and later) and during version
        # detection at any intensity. A community string is a password, so
        # scanning 161 would be one default-credential guess per host.
        assert 161 not in UDP_PORTS
        assert UDP_PORTS == (53, 111, 123, 2049, 11211)
        for ipv6 in (False, True):
            ports = value_of(build(PRIVILEGED, mode="udp", ipv6=ipv6), "-p").split(",")
            assert "161" not in ports

    def test_ipv6_flag(self) -> None:
        assert "-6" in build(ipv6=True).options
        assert "-6" not in build(ipv6=False).options

    def test_unknown_mode(self) -> None:
        with pytest.raises(NmapOptionError):
            build(mode="aggressive")  # type: ignore[arg-type]

    def test_port_spec_only_belongs_to_the_port_scan(self) -> None:
        for mode in ("discovery", "udp"):
            with pytest.raises(NmapOptionError):
                build_command(
                    PRIVILEGED,
                    mode=mode,
                    ports=TOP_1000,
                    ipv6=False,
                    max_rate=10,
                    host_timeout_s=60,
                )
        with pytest.raises(NmapOptionError):
            build_command(UNPRIVILEGED, mode="ports", ipv6=False, max_rate=10, host_timeout_s=60)


class TestPorts:
    def test_top_ports(self) -> None:
        command = build(ports=parse_ports("top-100"))
        assert value_of(command, "--top-ports") == "100"
        assert "-p" not in command.options

    def test_explicit_list_is_compressed_into_ranges(self) -> None:
        command = build(ports=parse_ports("443,22,80,8000-8003,8004"))
        assert value_of(command, "-p") == "22,80,443,8000-8004"
        assert "--top-ports" not in command.options

    def test_all_ports(self) -> None:
        assert value_of(build(ports=parse_ports("1-65535")), "-p") == "1-65535"

    def test_format_port_list(self) -> None:
        assert format_port_list([80, 22, 23, 80, 24]) == "22-24,80"
        assert format_port_list([65535]) == "65535"

    @pytest.mark.parametrize(
        "spec",
        [
            PortSpec("x", None, ()),
            PortSpec("x", None, (0,)),
            PortSpec("x", None, (22, 65536)),
            PortSpec("x", None, (-1,)),
            PortSpec("x", 0, ()),
            PortSpec("x", 70000, ()),
            PortSpec("x", 100, (22,)),
            PortSpec("x", None, (True,)),
            PortSpec("x", None, ("22",)),  # type: ignore[arg-type]
            PortSpec("x", None, (22.0,)),  # type: ignore[arg-type]
            PortSpec("x", "100; rm -rf /", ()),  # type: ignore[arg-type]
        ],
    )
    def test_invalid_port_specs(self, spec: PortSpec) -> None:
        with pytest.raises(NmapOptionError):
            build(ports=spec)

    def test_too_fragmented_port_list_is_refused(self) -> None:
        every_other = PortSpec("x", None, tuple(range(1, 20001, 2)))
        with pytest.raises(NmapOptionError, match="ranges"):
            build(ports=every_other)


class TestExclusions:
    def test_no_exclusions_no_option(self) -> None:
        assert "--exclude" not in build().options

    def test_ipv4_run_gets_ipv4_exclusions_as_comma_separated_cidr(self) -> None:
        command = build(exclude_networks=EXCLUSIONS)
        assert value_of(command, "--exclude") == "10.20.0.1/32,10.20.0.200/29"

    def test_ipv6_run_gets_only_ipv6_exclusions(self) -> None:
        command = build(ipv6=True, exclude_networks=EXCLUSIONS)
        assert value_of(command, "--exclude") == "fd00:20::dead/128"

    def test_other_family_only_means_no_option(self) -> None:
        only_v6 = (ipaddress.ip_network("fd00:20::dead/128"),)
        assert "--exclude" not in build(ipv6=False, exclude_networks=only_v6).options

    def test_exclusions_are_present_in_every_mode(self) -> None:
        for mode in MODES:
            command = build(PRIVILEGED, mode=mode, exclude_networks=EXCLUSIONS)
            assert value_of(command, "--exclude") == "10.20.0.1/32,10.20.0.200/29", mode

    def test_adjacent_blocks_are_merged(self) -> None:
        nets = (ipaddress.ip_network("10.20.0.0/25"), ipaddress.ip_network("10.20.0.128/25"))
        assert value_of(build(exclude_networks=nets), "--exclude") == "10.20.0.0/24"

    def test_each_item_is_a_network_nmap_can_parse(self) -> None:
        value = value_of(build(exclude_networks=EXCLUSIONS), "--exclude")
        for item in value.split(","):
            ipaddress.ip_network(item, strict=True)

    def test_free_text_is_refused(self) -> None:
        with pytest.raises(NmapOptionError):
            build(exclude_networks=["10.20.0.1,scanme.nmap.org"])  # type: ignore[list-item]

    def test_too_many_blocks_are_refused(self) -> None:
        nets = [ipaddress.ip_network(f"10.{i // 256}.{i % 256}.1/32") for i in range(1001)]
        with pytest.raises(NmapOptionError, match="exclusion"):
            build(exclude_networks=nets)


class TestNumericInput:
    @pytest.mark.parametrize(
        ("rate", "expected"),
        [
            (300, "300"),
            (30.0, "30"),
            (2.5, "2.5"),
            (33.339, "33.33"),
            (0.019, "0.01"),
            (10000, "10000"),
        ],
    )
    def test_rate_formatting_never_rounds_up(self, rate: float, expected: str) -> None:
        assert value_of(build(max_rate=rate), "--max-rate") == expected

    @pytest.mark.parametrize(
        "rate",
        [0, -1, 0.001, 10001, float("inf"), float("nan"), True, "100", "100 --min-rate 9000", None],
    )
    def test_invalid_rate(self, rate: object) -> None:
        with pytest.raises(NmapOptionError):
            build(max_rate=rate)  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        ("timeout", "expected"), [(900, "900s"), (30.9, "30s"), (7200, "7200s")]
    )
    def test_host_timeout_formatting(self, timeout: float, expected: str) -> None:
        assert value_of(build(host_timeout_s=timeout), "--host-timeout") == expected

    @pytest.mark.parametrize(
        "timeout", [0, -5, 0.5, 86401, float("inf"), float("nan"), False, "15m", "0", None]
    )
    def test_invalid_host_timeout(self, timeout: object) -> None:
        for mode in ("discovery", "ports"):
            with pytest.raises(NmapOptionError):
                build(mode=mode, host_timeout_s=timeout)  # type: ignore[arg-type]

    def test_ipv6_must_be_a_bool(self) -> None:
        with pytest.raises(NmapOptionError):
            build(ipv6="yes")  # type: ignore[arg-type]


class TestSweep:
    @pytest.mark.parametrize("info", [UNPRIVILEGED, PRIVILEGED])
    def test_finds_open_ports_without_version_detection(self, info: nmap.NmapInfo) -> None:
        options = build(info, mode="sweep", max_parallelism=8).options
        assert not {"-sV", "-sU", "--script"} & set(options)
        assert {"-Pn", "--open", "--stats-every", "--host-timeout"} <= set(options)
        assert ("-sS" if info.privileged else "-sT") in options
        # The same command otherwise: rate, retries, ports and timeout.
        detection = build(info, mode="ports", max_parallelism=8).options
        assert [o for o in detection if o != "-sV"] == list(options)

    def test_needs_ports(self) -> None:
        with pytest.raises(NmapOptionError, match="port specification"):
            build(mode="sweep", ports=None)


class TestParallelism:
    """--max-parallelism is what bounds version detection; --max-rate does not."""

    def test_option_is_on_the_allow_list_and_its_opposite_is_forbidden(self) -> None:
        assert "--max-parallelism" in ALLOWED_OPTIONS
        # The lower bound would make Nmap send faster than it judges safe.
        assert "--min-parallelism" in FORBIDDEN_OPTIONS
        check_options([*BASE_OPTIONS, "--max-parallelism", "2"])

    def test_absent_unless_asked_for(self) -> None:
        for mode in MODES:
            assert "--max-parallelism" not in build(PRIVILEGED, mode=mode).options

    @pytest.mark.parametrize("info", [UNPRIVILEGED, PRIVILEGED])
    @pytest.mark.parametrize(("value", "expected"), [(1, "1"), (2, "2"), (16, "16"), (100, "100")])
    def test_port_scan(self, info: NmapInfo, value: int, expected: str) -> None:
        command = build(info, max_parallelism=value)
        assert value_of(command, "--max-parallelism") == expected
        assert "-sV" in command.options
        check_options(command.options)

    def test_udp_scan(self) -> None:
        command = build(PRIVILEGED, mode="udp", max_parallelism=2)
        assert value_of(command, "--max-parallelism") == "2"
        check_options(command.options)

    def test_not_accepted_for_host_discovery(self) -> None:
        # Nmap counts the cap over the whole run. In a sweep of hundreds of
        # addresses it would slow the sweep and bound nothing per host.
        with pytest.raises(NmapOptionError, match="host discovery"):
            build(mode="discovery", max_parallelism=2)

    @pytest.mark.parametrize(
        "value",
        [0, -1, 101, 10_000, 2.0, 2.5, float("nan"), True, False, "2", "2 --min-rate 9000", [2]],
    )
    def test_invalid_values(self, value: object) -> None:
        for info, mode in ((UNPRIVILEGED, "ports"), (PRIVILEGED, "udp"), (PRIVILEGED, "discovery")):
            with pytest.raises(NmapOptionError):
                build(info, mode=mode, max_parallelism=value)  # type: ignore[arg-type]

    def test_upper_bound_is_where_nmap_stops_caring(self) -> None:
        # service_scan.cc uses 100 when the option is absent.
        assert nmap.MAX_PARALLELISM == 100


class TestScriptDatabase:
    def test_parse(self) -> None:
        scripts = parse_script_db(SCRIPT_DB)
        assert scripts["ssh2-enum-algos"] == {"discovery", "safe"}
        assert scripts["ftp-brute"] == {"brute", "intrusive"}
        assert scripts["http-robots.txt"] == {"default", "discovery", "safe"}
        assert len(scripts) == 14

    def test_malformed_lines_are_ignored(self) -> None:
        text = (
            'Entry { filename = "../../etc/passwd.nse", categories = { "safe", } }\n'
            'Entry { filename = "ok.nse", categories = { "safe", } } trailing\n'
            "garbage\n"
            'Entry { filename = "good.nse", categories = { "safe", } }\r\n'
        )
        assert set(parse_script_db(text)) == {"good"}

    def test_duplicate_entries_take_the_union(self) -> None:
        text = (
            'Entry { filename = "twice.nse", categories = { "safe", } }\n'
            'Entry { filename = "twice.nse", categories = { "exploit", } }\n'
        )
        assert parse_script_db(text)["twice"] == {"safe", "exploit"}
        with pytest.raises(ValueError, match="exploit"):
            validate_nse_scripts(["twice"], text)

    def test_hostile_database_does_not_hang(self) -> None:
        line = 'Entry { filename = "a.nse", categories = {' + ' "a",' * 200_000 + " } }"
        assert parse_script_db(line) == {}
        with pytest.raises(ValueError, match="large"):
            parse_script_db("x" * (nmap.MAX_SCRIPT_DB_BYTES + 1))

    @pytest.mark.parametrize(
        "name", ["ssh2-enum-algos", "ftp-anon", "snmp-info", "http-robots.txt"]
    )
    def test_safe_scripts_are_accepted(self, name: str) -> None:
        validate_nse_scripts([name], SCRIPT_DB)

    def test_safe_vuln_script_is_accepted(self) -> None:
        # "vuln" names the subject, not the risk: see FORBIDDEN_NSE_CATEGORIES.
        validate_nse_scripts(["smb-vuln-ms17-010"], SCRIPT_DB)

    @pytest.mark.parametrize(
        ("name", "why"),
        [
            ("ftp-brute", "brute"),
            ("http-shellshock", "exploit"),
            ("http-slowloris", "dos"),
            ("dns-fuzz", "fuzzer"),
            ("http-open-proxy", "external"),
            ("broadcast-ping", "broadcast"),
            ("smtp-strangeport", "malware"),
            ("unsafe-and-safe", "exploit"),
            ("uncategorised", "not in category 'safe'"),
            ("no-such-script", "not listed"),
        ],
    )
    def test_unsafe_or_unknown_scripts_are_rejected(self, name: str, why: str) -> None:
        with pytest.raises(ValueError, match=why):
            validate_nse_scripts([name], SCRIPT_DB)

    def test_intrusive_alone_is_rejected(self) -> None:
        text = 'Entry { filename = "poke.nse", categories = { "intrusive", } }\n'
        with pytest.raises(ValueError, match="intrusive"):
            validate_nse_scripts(["poke"], text)

    def test_one_bad_script_rejects_the_whole_request(self) -> None:
        with pytest.raises(ValueError):
            validate_nse_scripts(["ssh2-enum-algos", "ftp-brute"], SCRIPT_DB)

    @pytest.mark.parametrize(
        "name",
        [
            "safe",
            "default",
            "vuln",
            "all",
            "not",
            "http-*",
            "*",
            "ssh2-enum-algos,ftp-brute",
            "safe or intrusive",
            "not intrusive",
            "+ssh2-enum-algos",
            "ssh2-enum-algos.nse",
            "/tmp/evil",
            "../ssh2-enum-algos",
            "..",
            ".ssh2-enum-algos",
            r"scripts\ssh2-enum-algos",
            "--script-args=x",
            "SSH2-ENUM-ALGOS",
            "",
            " ssh2-enum-algos",
        ],
    )
    def test_categories_wildcards_expressions_and_paths_are_rejected(self, name: str) -> None:
        with pytest.raises(ValueError):
            validate_nse_scripts([name], SCRIPT_DB)


class TestScriptsInCommands:
    @pytest.fixture
    def info(self, tmp_path: Path) -> NmapInfo:
        script_db = tmp_path / "script.db"
        script_db.write_text(SCRIPT_DB, encoding="utf-8")
        return NmapInfo("/usr/bin/nmap", (7, 95), "7.95", privileged=False, script_db=script_db)

    def test_allow_list_is_the_reviewed_set(self) -> None:
        assert {
            "nfs-showmount",
            "rdp-enum-encryption",
            "smb-protocols",
            "smb2-security-mode",
        } == nmap.ALLOWED_NSE_SCRIPTS

    def test_safe_script_not_on_the_sussus_allow_list_is_rejected(self, info: NmapInfo) -> None:
        validate_nse_scripts(["ssh2-enum-algos"], SCRIPT_DB)  # safe as far as Nmap knows
        with pytest.raises(NmapOptionError, match="allow-list"):
            build(info, scripts=["ssh2-enum-algos"])

    def test_allow_listed_safe_script_is_emitted_by_name(
        self, info: NmapInfo, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        allowed = frozenset({"ssh2-enum-algos", "ftp-anon"})
        monkeypatch.setattr(nmap, "ALLOWED_NSE_SCRIPTS", allowed)
        command = build(info, scripts=["ssh2-enum-algos", "ftp-anon", "ftp-anon"])
        assert value_of(command, "--script") == "ftp-anon,ssh2-enum-algos"
        assert "-sC" not in command.options
        assert "--script-args" not in command.options
        check_options(command.options)

    def test_allow_listed_but_unsafe_in_this_installation_is_rejected(
        self, info: NmapInfo, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(nmap, "ALLOWED_NSE_SCRIPTS", frozenset({"ftp-brute", "gone"}))
        with pytest.raises(NmapOptionError, match="brute"):
            build(info, scripts=["ftp-brute"])
        with pytest.raises(NmapOptionError, match="not listed"):
            build(info, scripts=["gone"])

    def test_without_script_db_nothing_can_be_vetted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(nmap, "ALLOWED_NSE_SCRIPTS", frozenset({"ssh2-enum-algos"}))
        with pytest.raises(NmapOptionError, match=r"script\.db"):
            build(UNPRIVILEGED, scripts=["ssh2-enum-algos"])
        missing = NmapInfo("/usr/bin/nmap", (7, 95), "7.95", False, Path("/nonexistent/script.db"))
        with pytest.raises(NmapOptionError, match=r"script\.db"):
            build(missing, scripts=["ssh2-enum-algos"])

    def test_scripts_are_not_run_during_discovery(
        self, info: NmapInfo, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(nmap, "ALLOWED_NSE_SCRIPTS", frozenset({"ssh2-enum-algos"}))
        with pytest.raises(NmapOptionError, match="discovery"):
            build(info, mode="discovery", scripts=["ssh2-enum-algos"])

    def test_a_script_run_skips_version_detection(
        self, info: NmapInfo, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(nmap, "ALLOWED_NSE_SCRIPTS", frozenset({"ssh2-enum-algos"}))
        command = build(
            info, mode="scripts", ports=parse_ports("3389"), scripts=["ssh2-enum-algos"]
        )
        assert "-sV" not in command.options
        assert value_of(command, "--script") == "ssh2-enum-algos"
        assert "-sV" in build(info, mode="ports", scripts=["ssh2-enum-algos"]).options
        with pytest.raises(NmapOptionError, match="at least one script"):
            build(info, mode="scripts", ports=parse_ports("3389"))

    def test_a_single_string_is_not_a_list_of_scripts(self, info: NmapInfo) -> None:
        with pytest.raises(NmapOptionError):
            build(info, scripts="ssh2-enum-algos")


class TestVersion:
    def test_release(self) -> None:
        assert parse_nmap_version("Nmap version 7.95 ( https://nmap.org )") == ((7, 95), "7.95")

    def test_full_output_and_suffix(self) -> None:
        output = (
            "Nmap version 7.94SVN ( https://nmap.org )\n"
            "Platform: x86_64-pc-linux-gnu\n"
            "Compiled with: liblua-5.4.6 openssl-3.0.13 libssh2-1.11.0 nmap-libpcre2-10.42\n"
        )
        assert parse_nmap_version(output) == ((7, 94), "7.94SVN")

    def test_three_part_version(self) -> None:
        assert parse_nmap_version("Nmap version 7.9.1 ( https://nmap.org )") == ((7, 9, 1), "7.9.1")

    @pytest.mark.parametrize(
        "output",
        [
            "",
            "Python 3.12.4",
            "nmap: command not found",
            "Ncat: Version 7.95 ( https://nmap.org/ncat )",
            "Nmap version ( https://nmap.org )",
            "Nmap version 99999.1",
            "x" * 100_000,
        ],
    )
    def test_not_nmap(self, output: str) -> None:
        assert parse_nmap_version(output) is None


class TestFindNmap:
    async def test_not_installed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(shutil, "which", lambda name: None)
        assert await find_nmap() is None

    async def test_found(self, monkeypatch: pytest.MonkeyPatch) -> None:
        async def fake_version(executable: str, *options: str) -> str | None:
            assert (executable, options) == ("/usr/bin/nmap", ("--version",))
            return "Nmap version 7.95 ( https://nmap.org )\nPlatform: x86_64-pc-linux-gnu\n"

        monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/nmap")
        monkeypatch.setattr(nmap, "_local_output", fake_version)
        monkeypatch.setattr(nmap, "is_privileged", lambda: True)
        monkeypatch.setattr(nmap, "locate_script_db", lambda executable: None)
        monkeypatch.setattr(nmap, "is_wsl", lambda: False)
        info = await find_nmap()
        assert info == NmapInfo("/usr/bin/nmap", (7, 95), "7.95", privileged=True, script_db=None)

    async def test_a_program_that_is_not_nmap_is_rejected(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Runs a real local process ("python --version"); no network involved.
        monkeypatch.setattr(shutil, "which", lambda name: sys.executable)
        assert await find_nmap() is None

    async def test_a_program_that_cannot_be_started(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(shutil, "which", lambda name: str(tmp_path / "missing-nmap"))
        assert await find_nmap() is None

    async def test_the_most_common_ports_are_asked_for_without_a_target(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        given: list[tuple[str, ...]] = []

        async def fake(executable: str, *options: str) -> str | None:
            given.append(options)
            return "<nmaprun/>"

        assert await nmap.list_top_ports(str(tmp_path / "missing-nmap"), 1000) == ""
        monkeypatch.setattr(nmap, "_local_output", fake)
        assert await nmap.list_top_ports("/usr/bin/nmap", 1000) == "<nmaprun/>"
        # Nothing that is not an option or an option's value: that would be a target.
        assert given == [("--top-ports", "1000", "-sT", "-n", "-Pn", "-oX", "-")]
        with pytest.raises(nmap.NmapOptionError):
            await nmap.list_top_ports("/usr/bin/nmap", 0)

    @pytest.mark.skipif(shutil.which("nmap") is None, reason="needs Nmap")
    async def test_nmap_says_which_ports_its_most_common_are(self) -> None:
        """Runs Nmap without a target; no network involved."""
        path = shutil.which("nmap")
        assert path is not None
        numbers = top_port_numbers(await nmap.list_top_ports(path, 100))
        assert len(numbers) == 100
        assert {22, 80, 443} <= set(numbers)

    def test_privilege_detection_never_fails(self) -> None:
        assert nmap.is_privileged() in (True, False)
        if sys.platform == "win32":
            assert nmap.is_privileged() is False


class TestWsl:
    """WSL2 with mirrored networking lost the replies to raw SYN probes: open ports
    came back as nothing, while -sT from the same distro found them (decision log,
    "First real-network scan"). ARP discovery as root worked there."""

    def test_port_scan_connects_under_wsl_even_as_root(self) -> None:
        options = build(WSL_ROOT).options
        assert "-sT" in options
        assert "-sS" not in options

    def test_discovery_keeps_its_raw_probes_under_wsl(self) -> None:
        options = build(WSL_ROOT, mode="discovery", ports=None).options
        assert "-PE" in options
        assert "--unprivileged" not in options

    def test_no_udp_scan_under_wsl(self) -> None:
        with pytest.raises(NmapOptionError, match="WSL"):
            build(WSL_ROOT, mode="udp", ports=None)

    @pytest.mark.parametrize(
        ("osrelease", "expected"),
        [
            ("6.6.87.2-microsoft-standard-WSL2\n", True),
            ("4.4.0-19041-Microsoft\n", True),  # WSL1
            ("6.12.48+deb13-amd64\n", False),
        ],
    )
    def test_wsl_is_recognised_from_the_kernel_release(
        self, tmp_path: Path, osrelease: str, expected: bool
    ) -> None:
        release = tmp_path / "osrelease"
        release.write_text(osrelease, encoding="ascii")
        assert nmap.is_wsl(release, tmp_path / "no-dockerenv") is expected

    def test_a_container_under_wsl_is_not_wsl(self, tmp_path: Path) -> None:
        release = tmp_path / "osrelease"
        release.write_text("6.18.33.2-microsoft-standard-WSL2\n", encoding="ascii")
        dockerenv = tmp_path / ".dockerenv"
        dockerenv.touch()
        assert nmap.is_wsl(release, dockerenv) is False

    def test_no_kernel_release_is_not_wsl(self, tmp_path: Path) -> None:
        assert nmap.is_wsl(tmp_path / "missing", tmp_path / "no-dockerenv") is False


class TestLocateScriptDb:
    @pytest.fixture(autouse=True)
    def _no_real_home(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        # ~/.nmap is on Nmap's search path; the developer's own must not interfere.
        monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")

    def test_next_to_the_executable(self, tmp_path: Path) -> None:
        scripts = tmp_path / "nmap" / "scripts"
        scripts.mkdir(parents=True)
        (scripts / "script.db").write_text("", encoding="utf-8")
        executable = tmp_path / "nmap" / "nmap"
        assert locate_script_db(str(executable), {}) == scripts / "script.db"

    def test_share_directory_beside_bin(self, tmp_path: Path) -> None:
        scripts = tmp_path / "share" / "nmap" / "scripts"
        scripts.mkdir(parents=True)
        (scripts / "script.db").write_text("", encoding="utf-8")
        executable = tmp_path / "bin" / "nmap"
        found = locate_script_db(str(executable), {})
        assert found is not None
        assert found.resolve() == (scripts / "script.db").resolve()

    def test_nmapdir_wins(self, tmp_path: Path) -> None:
        for name in ("custom", "nmap"):
            (tmp_path / name / "scripts").mkdir(parents=True)
            (tmp_path / name / "scripts" / "script.db").write_text("", encoding="utf-8")
        found = locate_script_db(
            str(tmp_path / "nmap" / "nmap"), {"NMAPDIR": str(tmp_path / "custom")}
        )
        assert found == tmp_path / "custom" / "scripts" / "script.db"

    def test_absent_is_not_an_error(self, tmp_path: Path) -> None:
        found = locate_script_db(str(tmp_path / "bin" / "nmap"), {})
        # Only a system-wide Nmap installation could still provide one.
        assert found is None or found.parts[-2:] == ("scripts", "script.db")
