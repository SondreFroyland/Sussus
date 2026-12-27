"""Nmap XML is hostile input: parse what is valid, refuse or skip the rest, never hang."""

from __future__ import annotations

import socket
import time
import urllib.request
from collections.abc import Sequence
from pathlib import Path

import pytest

from sussus.discovery import nmap_xml
from sussus.discovery.cpe import service_cpes
from sussus.discovery.models import MAX_BANNER_CHARS, Service
from sussus.discovery.nmap_xml import (
    NmapHost,
    NmapOutputError,
    NmapRun,
    parse_nmap_xml,
    sanitize_text,
)
from sussus.scan.plan import parse_ports

FIXTURES = Path(__file__).parent.parent / "fixtures" / "nmap"

# Hostile input must be handled in time proportional to its size. The inputs
# below take well under a second; a quadratic loop or a backtracking regex
# over the same megabytes takes minutes, so the bound is generous enough for
# a slow CI machine and still fails on the regression it is there to catch.
MAX_PARSE_SECONDS = 10.0

HEADER = (
    '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE nmaprun>\n'
    '<nmaprun scanner="nmap" version="7.95" xmloutputversion="1.05">\n'
    '<verbose level="0"/><debugging level="0"/>\n'
)
FOOTER = (
    '<runstats><finished time="1" elapsed="1" exit="success"/>'
    '<hosts up="1" down="0" total="1"/></runstats>\n</nmaprun>\n'
)


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def document(*hosts: str) -> bytes:
    return (HEADER + "".join(hosts) + FOOTER).encode("utf-8")


def host_xml(ports: str = "", address: str = "10.20.0.5", extra: str = "") -> str:
    return (
        '<host><status state="up" reason="user-set" reason_ttl="0"/>'
        f'<address addr="{address}" addrtype="ipv4"/>{extra}'
        f"<ports>{ports}</ports></host>\n"
    )


def port_xml(
    portid: str = "80",
    *,
    protocol: str = "tcp",
    state: str = "open",
    service: str = '<service name="http" method="table" conf="3"/>',
) -> str:
    return (
        f'<port protocol="{protocol}" portid="{portid}">'
        f'<state state="{state}" reason="syn-ack" reason_ttl="0"/>{service}</port>'
    )


def only_host(run: NmapRun) -> NmapHost:
    assert len(run.hosts) == 1
    return run.hosts[0]


def by_port(host: NmapHost) -> dict[int, Service]:
    return {service.port: service for service in host.services}


class TestDiscoveryRun:
    def test_the_ports_a_run_was_for(self) -> None:
        run = parse_nmap_xml(fixture("ports_tcp.xml"))
        assert run.tcp_ports.startswith("1,3-4,6-7,9,13,17,19-26,")  # shortened in the fixture
        assert 4 in parse_ports(run.tcp_ports).ports
        assert parse_nmap_xml(fixture("udp.xml")).tcp_ports == ""
        damaged = fixture("no_open_ports.xml").replace(b'services="22,80,443"', b'services="22;80"')
        assert parse_nmap_xml(damaged).tcp_ports == ""

    def test_up_and_down_hosts(self) -> None:
        run = parse_nmap_xml(fixture("discovery.xml"))
        assert run.version == "7.95"
        assert run.finished
        assert not run.truncated
        assert run.error == ""
        assert run.warnings == ()
        assert (run.hosts_up, run.hosts_down, run.hosts_total) == (3, 2, 5)
        states = {host.address: (host.up, host.reason) for host in run.hosts}
        assert states == {
            "10.20.0.1": (False, "no-response"),
            "10.20.0.5": (True, "echo-reply"),
            "10.20.0.8": (True, "syn-ack"),
            "10.20.0.9": (False, "no-response"),
            "10.20.0.20": (True, "reset"),
        }
        assert all(host.services == () and not host.timed_out for host in run.hosts)

    def test_mac_address_is_ignored_and_hosthint_is_not_a_host(self) -> None:
        run = parse_nmap_xml(fixture("discovery.xml"))
        assert [host.address for host in run.hosts].count("10.20.0.5") == 1
        assert not any(":" in host.address for host in run.hosts)
        host = run.host("10.20.0.8")
        assert host is not None
        assert host.up
        assert run.host("10.20.0.99") is None


class TestPortScan:
    def test_probed_services(self) -> None:
        run = parse_nmap_xml(fixture("ports_tcp.xml"))
        assert run.warnings == ()
        host = only_host(run)
        assert host.address == "10.20.0.5"
        assert host.up
        assert host.reason == "user-set"
        assert [s.port for s in host.services] == [22, 80, 443, 6379, 8009]
        ssh = by_port(host)[22]
        assert ssh == Service(
            port=22,
            proto="tcp",
            state="open",
            name="ssh",
            product="OpenSSH",
            version="9.2p1 Debian 2+deb12u3",
            extra_info="protocol 2.0",
            os_hint="Linux",
            banner="OpenSSH 9.2p1 Debian 2+deb12u3 (protocol 2.0)",
            tls=False,
            cpe23=service_cpes(
                ["cpe:/a:openbsd:openssh:9.2p1", "cpe:/o:linux:linux_kernel"],
                "OpenSSH",
                "9.2p1 Debian 2+deb12u3",
            ),
            detection="probed",
            confidence=10,
        )

    def test_cpes_are_converted_to_cpe23_applications(self) -> None:
        services = by_port(only_host(parse_nmap_xml(fixture("ports_tcp.xml"))))
        for port in (22, 80, 443, 6379):
            cpes = services[port].cpe23
            assert cpes, port
            assert all(cpe.startswith("cpe:2.3:a:") for cpe in cpes), port
        assert any(":openssh:" in cpe for cpe in services[22].cpe23)
        assert any(":http_server:2.4.57:" in cpe for cpe in services[443].cpe23)

    def test_cpe_module_receives_nmap_cpes_product_and_version(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[tuple[tuple[str, ...], str, str]] = []

        def fake(nmap_cpes: Sequence[str], product: str, version: str) -> tuple[str, ...]:
            calls.append((tuple(nmap_cpes), product, version))
            return ("cpe:2.3:a:test:test:1:*:*:*:*:*:*:*",)

        monkeypatch.setattr(nmap_xml, "service_cpes", fake)
        host = only_host(parse_nmap_xml(fixture("ports_tcp.xml")))
        assert calls == [
            (
                ("cpe:/a:openbsd:openssh:9.2p1", "cpe:/o:linux:linux_kernel"),
                "OpenSSH",
                "9.2p1 Debian 2+deb12u3",
            ),
            (("cpe:/a:igor_sysoev:nginx:1.22.1",), "nginx", "1.22.1"),
            (("cpe:/a:apache:http_server:2.4.57",), "Apache httpd", "2.4.57"),
            (("cpe:/a:redislabs:redis:7.0.15",), "Redis key-value store", "7.0.15"),
            ((), "", ""),
        ]
        assert host.services[0].cpe23 == ("cpe:2.3:a:test:test:1:*:*:*:*:*:*:*",)

    def test_ssl_tunnel(self) -> None:
        services = by_port(only_host(parse_nmap_xml(fixture("ports_tcp.xml"))))
        assert services[443].tls
        assert services[443].name == "http"
        assert services[443].banner == "Apache httpd 2.4.57 ((Debian))"
        assert not services[80].tls

    def test_port_table_guess_has_no_banner(self) -> None:
        ajp = by_port(only_host(parse_nmap_xml(fixture("ports_tcp.xml"))))[8009]
        assert ajp.detection == "table"
        assert ajp.confidence == 3
        assert ajp.name == "ajp13"
        assert ajp.banner == ""
        assert ajp.product == ""

    def test_ipv6_host(self) -> None:
        run = parse_nmap_xml(fixture("ports_ipv6.xml"))
        assert run.warnings == ()
        host = only_host(run)
        assert host.address == "fd00:20::10"
        assert host.hostnames == ("files.lab.test",)
        services = by_port(host)
        assert sorted(services) == [22, 443]
        assert services[443].tls
        assert services[22].os_hint == "Linux"
        assert services[22].extra_info == "Ubuntu Linux; protocol 2.0"

    def test_host_that_timed_out(self) -> None:
        run = parse_nmap_xml(fixture("host_timeout.xml"))
        host = only_host(run)
        assert host.address == "10.20.0.9"
        assert host.timed_out
        assert host.services == ()
        assert run.finished

    def test_udp_keeps_open_and_open_filtered_only(self) -> None:
        run = parse_nmap_xml(fixture("udp.xml"))
        assert run.warnings == ()
        host = only_host(run)
        states = {(s.proto, s.port): s.state for s in host.services}
        assert states == {
            ("udp", 53): "open",
            ("udp", 123): "open",
            ("udp", 11211): "open|filtered",
        }
        services = by_port(host)
        assert services[53].product == "ISC BIND"
        assert services[53].detection == "probed"
        assert services[11211].detection == "table"
        assert services[11211].banner == ""

    def test_open_only_run_without_open_ports_has_no_host(self) -> None:
        run = parse_nmap_xml(fixture("no_open_ports.xml"))
        assert run.hosts == ()
        assert run.finished
        assert not run.truncated
        assert (run.hosts_up, run.hosts_total) == (1, 1)
        assert run.warnings == ()

    def test_port_without_service_element(self) -> None:
        host = only_host(parse_nmap_xml(document(host_xml(port_xml("9999", service="")))))
        assert host.services == (Service(port=9999),)


class TestTruncatedOrBroken:
    def test_killed_mid_run_keeps_completed_hosts(self) -> None:
        run = parse_nmap_xml(fixture("truncated.xml"))
        assert run.truncated
        assert not run.finished
        assert [host.address for host in run.hosts] == ["10.20.0.5"]
        assert any("ended early" in warning for warning in run.warnings)

    @pytest.mark.parametrize("cut", [40, 60, 150, 250, 400, 700, 900, 1100, 1500, 1800])
    def test_any_truncation_point_is_handled(self, cut: int) -> None:
        data = fixture("ports_tcp.xml")[:-cut]
        run = parse_nmap_xml(data)
        assert run.truncated
        assert not run.finished
        assert len(run.hosts) <= 1

    def test_every_prefix_of_a_document_parses_or_fails_cleanly(self) -> None:
        data = fixture("udp.xml")
        outcomes: set[str] = set()
        # Stop before the closing tag: from there on the document is complete.
        for cut in range(0, data.rindex(b"</nmaprun>"), 7):
            try:
                run = parse_nmap_xml(data[:cut])
            except NmapOutputError:
                outcomes.add("error")
            else:
                assert run.truncated, cut
                outcomes.add("truncated")
        assert outcomes == {"error", "truncated"}

    @pytest.mark.parametrize(
        "data",
        [
            b"",
            b"   \n\t ",
            b"Starting Nmap 7.95 ( https://nmap.org )\n",
            b"\x00\xff\xfe\x00garbage",
            b"<",
            b"<?xml version='1.0'?>",
            b"<html><body>nmap</body></html>",
            b"<nmaprunx/>",
            b'<?xml version="1.0" encoding="no-such-encoding"?><nmaprun/>',
            b"{}",
        ],
    )
    def test_not_nmap_output(self, data: bytes) -> None:
        with pytest.raises(NmapOutputError):
            parse_nmap_xml(data)

    def test_missing_runstats_is_reported(self) -> None:
        run = parse_nmap_xml((HEADER + host_xml(port_xml()) + "</nmaprun>").encode())
        assert not run.finished
        assert not run.truncated
        assert len(run.hosts) == 1
        assert any("runstats" in warning for warning in run.warnings)

    def test_error_exit_is_reported(self) -> None:
        data = (
            HEADER + '<runstats><finished time="1" elapsed="0.1" exit="error" '
            'errormsg="Failed to resolve/decode supposed IPv6 source address"/>'
            '<hosts up="0" down="0" total="0"/></runstats></nmaprun>'
        ).encode()
        run = parse_nmap_xml(data)
        assert run.finished
        assert run.error == "Failed to resolve/decode supposed IPv6 source address"
        assert run.hosts_total == 0

    def test_garbage_after_a_complete_host(self) -> None:
        run = parse_nmap_xml(HEADER.encode() + host_xml(port_xml()).encode() + b"<<<\x01&bogus;")
        assert run.truncated
        assert len(run.hosts) == 1


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Make every way the standard library could fetch a URL fail loudly.

    Returns the list of attempts, which must stay empty. A parser that did
    try to fetch would fail the test here instead of sending a packet from
    the test suite.
    """
    attempts: list[str] = []

    def refuse(*args: object, **kwargs: object) -> None:
        attempts.append(repr(args)[:200])
        raise AssertionError("the XML parser tried to reach the network")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    return attempts


class TestHostileInput:
    def test_entity_expansion_is_refused(self) -> None:
        bomb = (
            '<?xml version="1.0"?>\n<!DOCTYPE nmaprun [\n'
            '<!ENTITY a "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">\n'
            '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">\n'
            '<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">\n'
            "]>\n"
            '<nmaprun scanner="nmap" version="&c;" xmloutputversion="1.05">'
            + host_xml(port_xml())
            + "</nmaprun>"
        )
        with pytest.raises(NmapOutputError, match="forbidden XML feature"):
            parse_nmap_xml(bomb.encode())

    def test_external_entity_is_refused(self, tmp_path: Path) -> None:
        secret = tmp_path / "secret.txt"
        secret.write_text("TOP-SECRET", encoding="utf-8")
        xxe = (
            '<?xml version="1.0"?>\n<!DOCTYPE nmaprun [\n'
            f'<!ENTITY xxe SYSTEM "{secret.as_uri()}">\n]>\n'
            '<nmaprun scanner="nmap" version="7.95" xmloutputversion="1.05">'
            '<host><status state="up" reason="&xxe;" reason_ttl="0"/>'
            '<address addr="10.20.0.5" addrtype="ipv4"/></host></nmaprun>'
        )
        with pytest.raises(NmapOutputError, match="forbidden XML feature"):
            parse_nmap_xml(xxe.encode())

    def test_external_dtd_is_not_fetched(self, no_network: list[str]) -> None:
        data = (
            '<?xml version="1.0"?>\n'
            '<!DOCTYPE nmaprun SYSTEM "http://192.0.2.1/evil.dtd">\n'
            '<nmaprun scanner="nmap" version="7.95" xmloutputversion="1.05">'
            + host_xml(port_xml())
            + FOOTER
        )
        # The reference is not followed, so the document is ordinary Nmap
        # output with a DOCTYPE line that means nothing.
        run = parse_nmap_xml(data.encode())
        assert no_network == []
        assert run.finished
        assert not run.truncated
        assert run.warnings == ()
        assert [s.port for s in only_host(run).services] == [80]

    def external_dtd_document(self, service: str) -> bytes:
        """A second host whose service uses "&evil;", which only the DTD could define."""
        return (
            '<?xml version="1.0"?>\n'
            '<!DOCTYPE nmaprun SYSTEM "http://192.0.2.1/evil.dtd">\n'
            '<nmaprun scanner="nmap" version="7.95" xmloutputversion="1.05">'
            + host_xml(port_xml())
            + host_xml(port_xml(service=service), address="10.20.0.6")
            + FOOTER
        ).encode()

    def test_undefined_entity_in_an_attribute_expands_to_nothing(
        self, no_network: list[str]
    ) -> None:
        service = '<service name="&evil;" product="a&evil;b" method="probed" conf="10"/>'
        run = parse_nmap_xml(self.external_dtd_document(service))
        assert no_network == []
        assert not run.truncated
        assert [host.address for host in run.hosts] == ["10.20.0.5", "10.20.0.6"]
        (svc,) = run.hosts[1].services
        # The parser skips a reference it has no definition for.
        assert svc.name == ""
        assert svc.product == "ab"

    def test_undefined_entity_in_element_text_ends_the_parse(self, no_network: list[str]) -> None:
        service = (
            '<service name="http" method="probed" conf="10"><cpe>cpe:/a:x:&evil;y</cpe></service>'
        )
        run = parse_nmap_xml(self.external_dtd_document(service))
        assert no_network == []
        # The host completed before the reference is kept, nothing after it.
        assert run.truncated
        assert [host.address for host in run.hosts] == ["10.20.0.5"]

    def test_enormous_attribute_values_are_capped(self) -> None:
        huge = "A" * 2_000_000
        service = (
            f'<service name="{huge}" product="{huge}" version="{huge}" extrainfo="{huge}" '
            f'ostype="{huge}" method="probed" conf="10"><cpe>cpe:/a:{huge}</cpe></service>'
        )
        extra = f'<hostnames><hostname name="{huge}" type="PTR"/></hostnames>'
        data = document(host_xml(port_xml(service=service), extra=extra))
        host = only_host(parse_nmap_xml(data))
        (svc,) = host.services
        assert len(svc.name) <= 64
        assert len(svc.product) <= 128
        assert len(svc.version) <= 64
        assert len(svc.extra_info) <= 256
        assert len(svc.os_hint) <= 64
        assert len(svc.banner) <= MAX_BANNER_CHARS
        assert svc.cpe23 == ()
        assert host.hostnames == ()

    def test_banner_is_capped_at_the_model_limit(self) -> None:
        service = (
            f'<service name="x" product="{"p" * 128}" version="{"v" * 64}" '
            f'extrainfo="{"e" * 256}" method="probed" conf="10"/>'
        )
        (svc,) = only_host(parse_nmap_xml(document(host_xml(port_xml(service=service))))).services
        assert len(svc.banner) <= MAX_BANNER_CHARS
        assert svc.banner.startswith("p" * 128 + " " + "v" * 64 + " (e")

    def test_control_characters_as_nmap_escapes_them(self) -> None:
        # Nmap writes bytes below 0x20 as "&#x1;" etc., which XML 1.0 forbids.
        service = (
            '<service name="http" product="Evil&#x1;&#x1b;[31mServer&#x0;&#x8;" '
            'version="1.0&#xa;&#xd;&#x9;injected" extrainfo="&#x7f;&#x85;&#x9f;x" '
            'method="probed" conf="10"/>'
        )
        data = document(host_xml(port_xml(service=service)), host_xml(port_xml(), "10.20.0.6"))
        run = parse_nmap_xml(data)
        assert not run.truncated
        assert [host.address for host in run.hosts] == ["10.20.0.5", "10.20.0.6"]
        (svc,) = run.hosts[0].services
        for text in (svc.product, svc.version, svc.extra_info, svc.banner):
            assert all(ch.isprintable() for ch in text), repr(text)
        assert "Server" in svc.product
        assert svc.version == "1.0 injected"
        assert svc.extra_info == "x"

    def test_unicode_trickery_is_removed(self) -> None:
        rlo, zero_width, bom, nel = "‮", "​", "﻿", "\u0085"
        service = (
            f'<service name="http" product="Apache{rlo}dptth{zero_width}{bom}" '
            f'version="2.4{nel}.57" method="probed" conf="10"/>'
        )
        (svc,) = only_host(parse_nmap_xml(document(host_xml(port_xml(service=service))))).services
        assert svc.product == "Apachedptth"
        # NEL is a line break: it becomes a space instead of vanishing.
        assert svc.version == "2.4 .57"

    @pytest.mark.parametrize(
        "portid",
        ["0", "65536", "9999999999999999999", "-1", "22abc", "", " 22", "2 2", "0x16", "٢٢", "1e3"],
    )
    def test_unexpected_port_numbers_are_skipped_with_a_warning(self, portid: str) -> None:
        data = document(host_xml(port_xml(portid) + port_xml("443")))
        run = parse_nmap_xml(data)
        assert [s.port for s in only_host(run).services] == [443]
        assert any("invalid number" in warning for warning in run.warnings)

    def test_port_without_number_is_skipped(self) -> None:
        port = '<port protocol="tcp"><state state="open" reason="x" reason_ttl="0"/></port>'
        run = parse_nmap_xml(document(host_xml(port + port_xml("443"))))
        assert [s.port for s in only_host(run).services] == [443]

    def test_boundary_ports_are_accepted(self) -> None:
        run = parse_nmap_xml(document(host_xml(port_xml("1") + port_xml("65535"))))
        assert [s.port for s in only_host(run).services] == [1, 65535]
        assert run.warnings == ()

    @pytest.mark.parametrize("state", ["closed", "filtered", "unfiltered", "closed|filtered"])
    def test_known_non_open_states_are_skipped_silently(self, state: str) -> None:
        run = parse_nmap_xml(document(host_xml(port_xml("22", state=state) + port_xml("443"))))
        assert [s.port for s in only_host(run).services] == [443]
        assert run.warnings == ()

    @pytest.mark.parametrize("state", ["OPEN", "open ", "pwned", "", "open|closed", "x" * 10_000])
    def test_unknown_states_are_skipped_with_a_warning(self, state: str) -> None:
        run = parse_nmap_xml(document(host_xml(port_xml("22", state=state) + port_xml("443"))))
        assert [s.port for s in only_host(run).services] == [443]
        assert len(run.warnings) == 1
        assert "unknown port state" in run.warnings[0]
        assert len(run.warnings[0]) < 200

    def test_port_without_state_is_skipped(self) -> None:
        port = '<port protocol="tcp" portid="22"><service name="x" method="table" conf="3"/></port>'
        run = parse_nmap_xml(document(host_xml(port + port_xml("443"))))
        assert [s.port for s in only_host(run).services] == [443]
        assert run.warnings

    @pytest.mark.parametrize("protocol", ["sctp", "ip", "", "TCP", "tcp; rm"])
    def test_other_protocols_are_skipped(self, protocol: str) -> None:
        ports = port_xml("22", protocol=protocol) + port_xml("443")
        run = parse_nmap_xml(document(host_xml(ports)))
        assert [(s.proto, s.port) for s in only_host(run).services] == [("tcp", 443)]
        assert any("protocol" in warning for warning in run.warnings)

    def test_same_port_tcp_and_udp_are_both_kept_duplicates_are_not(self) -> None:
        ports = (
            port_xml("53", service='<service name="first" method="table" conf="3"/>')
            + port_xml("53", protocol="udp")
            + port_xml("53", service='<service name="second" method="table" conf="3"/>')
        )
        run = parse_nmap_xml(document(host_xml(ports)))
        services = only_host(run).services
        assert [(s.proto, s.port, s.name) for s in services] == [
            ("tcp", 53, "first"),
            ("udp", 53, "http"),
        ]
        assert any("listed twice" in warning for warning in run.warnings)

    @pytest.mark.parametrize("conf", ["11", "-1", "ten", "", "9999999999999999999999"])
    def test_invalid_confidence(self, conf: str) -> None:
        service = f'<service name="http" method="probed" conf="{conf}"/>'
        run = parse_nmap_xml(document(host_xml(port_xml(service=service))))
        assert only_host(run).services[0].confidence == 0
        assert any("confidence" in warning for warning in run.warnings)

    def test_unknown_detection_method_is_the_weakest(self) -> None:
        service = '<service name="http" product="x" method="guessed" conf="5"/>'
        run = parse_nmap_xml(document(host_xml(port_xml(service=service))))
        (svc,) = only_host(run).services
        assert svc.detection == "table"
        assert svc.banner == ""
        assert any("detection method" in warning for warning in run.warnings)

    def test_tunnel_other_than_ssl_is_not_tls(self) -> None:
        service = '<service name="http" tunnel="ssh" method="probed" conf="10"/>'
        (svc,) = only_host(parse_nmap_xml(document(host_xml(port_xml(service=service))))).services
        assert not svc.tls

    def test_malformed_and_excess_cpes_are_ignored(self) -> None:
        cpes = (
            "<cpe>cpe:/a:apache:http_server:2.4.57</cpe>"
            "<cpe>not a cpe</cpe><cpe></cpe><cpe>cpe:/a:has space:x</cpe>"
            "<cpe>cpe:2.3:a:already:formatted:1:*:*:*:*:*:*:*</cpe>"
            "<cpe>cpe:/a:béta:x</cpe>" + "<cpe>cpe:/a:many:many:1</cpe>" * 20
        )
        service = f'<service name="http" method="probed" conf="10">{cpes}</service>'
        seen: list[tuple[str, ...]] = []

        def fake(nmap_cpes: Sequence[str], product: str, version: str) -> tuple[str, ...]:
            seen.append(tuple(nmap_cpes))
            return ()

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(nmap_xml, "service_cpes", fake)
            run = parse_nmap_xml(document(host_xml(port_xml(service=service))))
        (passed,) = seen
        assert passed[0] == "cpe:/a:apache:http_server:2.4.57"
        assert set(passed[1:]) == {"cpe:/a:many:many:1"}
        assert len(passed) <= nmap_xml.MAX_CPES
        assert any("CPE" in warning for warning in run.warnings)

    @pytest.mark.parametrize(
        "address",
        [
            "",
            "not-an-ip",
            "10.20.0.999",
            "10.20.0.5/24",
            "fe80::1%eth0",
            "10.20.0.5 ;id",
            "A" * 5000,
        ],
    )
    def test_host_with_unusable_address_is_skipped(self, address: str) -> None:
        run = parse_nmap_xml(document(host_xml(port_xml(), address), host_xml(port_xml())))
        assert [host.address for host in run.hosts] == ["10.20.0.5"]
        assert any("usable IP address" in warning for warning in run.warnings)

    def test_host_with_only_a_mac_address_is_skipped(self) -> None:
        host = (
            '<host><status state="up" reason="arp-response" reason_ttl="0"/>'
            '<address addr="02:42:0A:14:00:08" addrtype="mac"/></host>'
        )
        run = parse_nmap_xml(document(host))
        assert run.hosts == ()
        assert run.warnings

    def test_ipv4_mapped_ipv6_address_is_unwrapped(self) -> None:
        host = (
            '<host><status state="up" reason="syn-ack" reason_ttl="0"/>'
            '<address addr="::ffff:10.20.0.5" addrtype="ipv6"/></host>'
        )
        assert only_host(parse_nmap_xml(document(host))).address == "10.20.0.5"

    def test_ipv6_address_is_canonicalised(self) -> None:
        host = (
            '<host><status state="up" reason="syn-ack" reason_ttl="0"/>'
            '<address addr="FD00:0020:0000:0000:0000:0000:0000:0010" addrtype="ipv6"/></host>'
        )
        assert only_host(parse_nmap_xml(document(host))).address == "fd00:20::10"

    def test_duplicate_host_keeps_the_first(self) -> None:
        run = parse_nmap_xml(document(host_xml(port_xml("22")), host_xml(port_xml("443"))))
        assert [s.port for s in only_host(run).services] == [22]
        assert any("listed twice" in warning for warning in run.warnings)

    @pytest.mark.parametrize("state", ["UP", "", "alive", "up "])
    def test_unknown_host_state_is_not_up(self, state: str) -> None:
        host = (
            f'<host><status state="{state}" reason="x" reason_ttl="0"/>'
            '<address addr="10.20.0.5" addrtype="ipv4"/></host>'
        )
        run = parse_nmap_xml(document(host))
        assert not only_host(run).up
        assert run.warnings

    def test_host_without_status_is_not_up(self) -> None:
        run = parse_nmap_xml(document('<host><address addr="10.20.0.5" addrtype="ipv4"/></host>'))
        assert not only_host(run).up

    def test_invalid_hostnames_are_dropped(self) -> None:
        names = "".join(
            f'<hostname name="{name}" type="PTR"/>'
            for name in (
                "ok.lab.test",
                "OK.lab.test.",
                "bad host",
                "&lt;script&gt;alert(1)&lt;/script&gt;",
                "-leading.lab.test",
                "10.20.0",
                "",
                "a" * 300,
                "second.lab.test",
            )
        )
        extra = f"<hostnames>{names}</hostnames>"
        host = only_host(parse_nmap_xml(document(host_xml(port_xml(), extra=extra))))
        assert host.hostnames == ("ok.lab.test", "second.lab.test")

    def test_number_of_hostnames_is_capped(self) -> None:
        names = "".join(f'<hostname name="h{i}.lab.test" type="PTR"/>' for i in range(100))
        extra = f"<hostnames>{names}</hostnames>"
        host = only_host(parse_nmap_xml(document(host_xml(port_xml(), extra=extra))))
        assert len(host.hostnames) == nmap_xml.MAX_HOSTNAMES

    def test_warnings_are_capped(self) -> None:
        ports = "".join(port_xml(str(70000 + i)) for i in range(500))
        run = parse_nmap_xml(document(host_xml(ports)))
        assert len(run.warnings) == nmap_xml.MAX_WARNINGS + 1
        assert "suppressed" in run.warnings[-1]

    def test_nested_or_misplaced_elements_are_not_mistaken_for_results(self) -> None:
        inner = host_xml(port_xml("22"), "10.20.0.77")
        data = document(
            f"<hosthint>{inner}</hosthint>",
            f'<output type="interactive">{inner}</output>',
            host_xml(port_xml("443") + f"<port>{port_xml('8080')}</port>", extra=inner),
        )
        run = parse_nmap_xml(data)
        host = only_host(run)
        assert host.address == "10.20.0.5"
        assert [s.port for s in host.services] == [443]

    def test_oversized_document_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        data = fixture("ports_tcp.xml")
        monkeypatch.setattr(nmap_xml, "MAX_XML_BYTES", len(data) - 1)
        with pytest.raises(NmapOutputError, match="larger"):
            parse_nmap_xml(data)

    def test_too_many_elements_are_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(nmap_xml, "MAX_ELEMENTS", 1000)
        data = document(host_xml("<x/>" * 2000))
        with pytest.raises(NmapOutputError, match="elements"):
            parse_nmap_xml(data)

    def test_deep_nesting_is_refused(self) -> None:
        depth = 100_000
        data = (HEADER + "<a>" * depth + "</a>" * depth + FOOTER).encode()
        with pytest.raises(NmapOutputError, match="deep"):
            parse_nmap_xml(data)

    def test_number_of_hosts_is_capped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(nmap_xml, "MAX_HOSTS", 3)
        hosts = [host_xml(port_xml(), f"10.20.0.{i}") for i in range(1, 11)]
        run = parse_nmap_xml(document(*hosts))
        assert len(run.hosts) == 3
        assert any("more than 3 hosts" in warning for warning in run.warnings)

    def test_large_port_table_parses(self) -> None:
        service = (
            '<service name="http" product="nginx" version="1.22.1" method="probed" conf="10">'
            "<cpe>cpe:/a:igor_sysoev:nginx:1.22.1</cpe></service>"
        )
        ports = "".join(port_xml(str(n), service=service) for n in range(1, 20001))
        host = only_host(parse_nmap_xml(document(host_xml(ports))))
        assert len(host.services) == 20000
        assert host.services[-1].port == 20000

    def test_pathological_text_does_not_hang(self) -> None:
        # Long runs that would hurt a backtracking regex or a quadratic loop.
        nasty = "&#x" * 200_000 + "&#x0000000" * 50_000 + " " * 500_000 + "\t\n" * 100_000
        service = f'<service name="x" method="probed" conf="10"><cpe>{"cpe:/a:" * 50_000}</cpe>'
        data = (HEADER + host_xml(port_xml(service=service + "</service>")) + nasty).encode()
        started = time.process_time()
        run = parse_nmap_xml(data)
        elapsed = time.process_time() - started
        assert elapsed < MAX_PARSE_SECONDS, f"parsing took {elapsed:.1f} s"
        # The document breaks off inside the storm of character references;
        # the host before it is kept, its oversized CPE entry is not.
        assert run.truncated
        assert not run.finished
        (svc,) = only_host(run).services
        assert svc.name == "x"
        assert svc.cpe23 == ()

    def test_text_fields_never_contain_markup_breaking_controls(self) -> None:
        service = (
            '<service name="a&#10;b" product="&lt;script&gt;alert(1)&lt;/script&gt;" '
            'version="&quot;&apos;&amp;" method="probed" conf="10"/>'
        )
        (svc,) = only_host(parse_nmap_xml(document(host_xml(port_xml(service=service))))).services
        # Markup characters are data and are kept verbatim; escaping is the
        # report's job. Line breaks are not kept.
        assert svc.name == "a b"
        assert svc.product == "<script>alert(1)</script>"
        assert svc.version == "\"'&"


class TestSanitizeText:
    def test_examples(self) -> None:
        assert sanitize_text(None, 10) == ""
        assert sanitize_text("", 10) == ""
        assert sanitize_text("  a \t\r\n b  ", 10) == "a b"
        assert sanitize_text("abc\x00\x1b[0mdef", 20) == "abc[0mdef"
        assert sanitize_text("x" * 100, 10) == "x" * 10
        assert sanitize_text("abcdefghi jkl", 10) == "abcdefghi"
        assert sanitize_text("‮evil⁦", 10) == "evil"

    def test_work_is_bounded_by_the_limit(self) -> None:
        assert sanitize_text("\x00" * 10_000_000 + "tail", 16) == ""


def test_script_output_includes_host_scripts_of_the_wanted_host() -> None:
    xml = b"""<?xml version="1.0"?><nmaprun>
<host><address addr="172.28.0.100" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="445"><state state="open"/>
<script id="port-script" output="on 445"/></port>
<port protocol="tcp" portid="139"><script id="other-port" output="on 139"/></port></ports>
<hostscript><script id="smb-protocols" output="dialects: NT LM 0.12"/></hostscript></host>
<host><address addr="172.28.0.101" addrtype="ipv4"/>
<hostscript><script id="smb2-security-mode" output="not ours"/></hostscript></host>
</nmaprun>"""
    assert nmap_xml.parse_script_output(xml, "172.28.0.100", 445) == {
        "port-script": "on 445",
        "smb-protocols": "dialects: NT LM 0.12",
    }


# Prometheus 3.16 with basic auth on 9090, Nmap 7.94SVN -sV (start of the servicefp in
# tests/fixtures/nmap/recorded/recorded_servicefp_infra.xml, XML-escaped as Nmap wrote it).
PROMETHEUS_FP = (
    "SF-Port9090-TCP:V=7.94SVN%I=7%D=12/4%Time=6B12C97C%P=x86_64-pc-linux-gnu"
    "%r(GetRequest,C6,&quot;HTTP/1\\.0\\x20401\\x20Unauthorized\\r\\nContent-Type:\\x20"
    "text/plain;\\x20charset=utf-8\\r\\nWww-Authenticate:\\x20Basic\\r\\n\\r\\n"
    "Unauthorized\\n&quot;);"
)
# The non-HTTP line protocol in recorded_servicefp_stubs.xml (shortened).
LINE_PROTOCOL_FP = (
    "SF-Port17777-TCP:V=7.94SVN%I=7%D=12/4%Time=6B12C7F8%P=x86_64-pc-linux-gnu"
    "%r(NULL,D,&quot;\\*\\x20QZX\\x20ready\\r\\n&quot;)"
    "%r(GetRequest,25,&quot;\\*\\x20QZX\\x20ready\\r\\n\\*\\x20QZX\\x20ERR\\x20unknown"
    "\\x20verb\\r\\n&quot;);"
)


def fp_service(name: str, servicefp: str, *, method: str = "table", extra: str = "") -> str:
    conf = "3" if method == "table" else "10"
    return (
        f'<service name="{name}" servicefp="{servicefp}"{extra} method="{method}" conf="{conf}"/>'
    )


def parse_one(service: str, portid: str = "9090", protocol: str = "tcp") -> Service:
    run = parse_nmap_xml(document(host_xml(port_xml(portid, protocol=protocol, service=service))))
    assert run.warnings == ()
    (svc,) = only_host(run).services
    return svc


class TestHttpFingerprint:
    """No -sV match, but the fingerprint shows the service answering with HTTP."""

    def test_port_table_name_becomes_http(self) -> None:
        svc = parse_one(fp_service("zeus-admin", PROMETHEUS_FP))
        assert svc == Service(
            port=9090,
            name="http",
            extra_info="no Nmap version match (Nmap name: zeus-admin)",
            banner="HTTP/1.0 401",
            detection="banner",
            confidence=7,
        )

    def test_ssl_tunnel_is_kept(self) -> None:
        fp = PROMETHEUS_FP.replace("%I=7", "%T=SSL%I=7")
        svc = parse_one(fp_service("unknown", fp, extra=' tunnel="ssl"'))
        assert (svc.name, svc.tls) == ("http", True)
        assert svc.extra_info == "no Nmap version match (Nmap name: unknown)"

    def test_http_alias_from_the_port_table_is_named_http_too(self) -> None:
        svc = parse_one(fp_service("http-alt", PROMETHEUS_FP), portid="8080")
        assert svc.name == "http"
        assert svc.extra_info == "no Nmap version match (Nmap name: http-alt)"

    def test_without_fingerprint_nothing_changes(self) -> None:
        svc = parse_one('<service name="zeus-admin" method="table" conf="3"/>')
        assert (svc.name, svc.banner, svc.detection, svc.confidence) == (
            "zeus-admin",
            "",
            "table",
            3,
        )

    def test_non_http_fingerprint_keeps_the_port_table_name(self) -> None:
        svc = parse_one(fp_service("sw-orion", LINE_PROTOCOL_FP), portid="17777")
        assert (svc.name, svc.banner, svc.extra_info, svc.detection) == (
            "sw-orion",
            "",
            "",
            "table",
        )

    def test_a_version_match_is_never_overridden(self) -> None:
        # A soft match is method="probed" and may still carry a fingerprint
        # (service_scan.cc, shouldWePrintFingerprint).
        svc = parse_one(fp_service("rtsp", PROMETHEUS_FP, method="probed"))
        assert (svc.name, svc.detection, svc.confidence) == ("rtsp", "probed", 10)
        assert svc.extra_info == ""

    def test_udp_is_left_alone(self) -> None:
        svc = parse_one(fp_service("unknown", PROMETHEUS_FP), protocol="udp")
        assert svc.name == "unknown"

    @pytest.mark.parametrize(
        "response",
        [
            # Not at the start of a response.
            "\\*\\x20QZX\\x20HTTP/1\\.1\\x20200\\x20OK\\r\\n",
            # Other protocols with HTTP-like status lines.
            "RTSP/1\\.0\\x20200\\x20OK\\r\\n",
            "SIP/2\\.0\\x20200\\x20OK\\r\\n",
            # Not a status line: no code, a code outside 100-599, unescaped space or dot.
            "HTTP/1\\.1\\x20\\r\\n",
            "HTTP/1\\.1\\x20999\\x20X\\r\\n",
            "HTTP/1.1 200 OK",
            "HTTP/2\\.0\\x20200\\r\\n",
        ],
    )
    def test_only_an_http_status_line_starting_a_response_counts(self, response: str) -> None:
        fp = f"SF-Port80-TCP:V=7.94SVN%I=7%r(GetRequest,20,&quot;{response}&quot;);"
        assert nmap_xml.http_status_in_fingerprint(fp.replace("&quot;", '"')) == ""
        assert parse_one(fp_service("unknown", fp)).name == "unknown"

    def test_status_line_in_a_later_response_counts(self) -> None:
        fp = LINE_PROTOCOL_FP.replace(");", ")") + (
            "%r(HTTPOptions,12,&quot;HTTP/1\\.1\\x20404\\x20Not\\x20Found\\r\\n&quot;);"
        )
        assert parse_one(fp_service("unknown", fp)).banner == "HTTP/1.1 404"

    def test_status_line_past_the_cap_is_ignored(self) -> None:
        unit = '%r(NULL,1,"x")'
        filler = unit.replace('"', "&quot;") * (nmap_xml._MAX_SERVICEFP // len(unit) + 1)
        fp = filler + "%r(GetRequest,12,&quot;HTTP/1\\.1\\x20200\\x20OK&quot;);"
        assert parse_one(fp_service("unknown", fp)).name == "unknown"

    def test_hostile_fingerprint_is_linear(self) -> None:
        # Near-misses everywhere: the search must not backtrack across them.
        near_miss = '%r(GetRequest,FFFFFFFF,"HTTP/1\\.1\\x20' * 200_000
        start = time.process_time()
        assert nmap_xml.http_status_in_fingerprint(near_miss) == ""
        assert time.process_time() - start < MAX_PARSE_SECONDS


class TestSambaWithoutSmb1:
    """Nmap names Samba's refusal of every SMBv1 dialect "4.6.2" (7.94) or "4" (the
    current probe file): no release, so no version and no versioned CPE."""

    @pytest.mark.parametrize("version", ["4.6.2", "4"])
    def test_version_is_dropped(self, version: str) -> None:
        service = (
            f'<service name="netbios-ssn" product="Samba smbd" version="{version}" '
            f'method="probed" conf="10"><cpe>cpe:/a:samba:samba:{version}</cpe></service>'
        )
        svc = parse_one(service, portid="445")
        assert svc.product == "Samba smbd" and svc.version == ""
        assert svc.cpe23 == ("cpe:2.3:a:samba:samba:*:*:*:*:*:*:*:*",)
        assert svc.extra_info == f"SMBv1 refused; Nmap's version {version} names no Samba release"
        assert svc.banner == f"Samba smbd ({svc.extra_info})"

    def test_a_real_version_is_kept(self) -> None:
        service = (
            '<service name="netbios-ssn" product="Samba smbd" version="4.17.12" '
            'method="probed" conf="10"><cpe>cpe:/a:samba:samba:4.17.12</cpe></service>'
        )
        svc = parse_one(service, portid="445")
        assert svc.version == "4.17.12"
        assert svc.cpe23 == ("cpe:2.3:a:samba:samba:4.17.12:*:*:*:*:*:*:*",)
