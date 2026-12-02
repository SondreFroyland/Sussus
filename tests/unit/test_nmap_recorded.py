"""Parser against output recorded from real Nmap 7.93 scanning the Docker lab.

Re-record with the commands in tests/fixtures/nmap/README.md when the lab changes.
"""

from __future__ import annotations

from pathlib import Path

from sussus.discovery.nmap_xml import parse_nmap_xml

RECORDED = Path(__file__).parents[1] / "fixtures" / "nmap" / "recorded"


def test_discovery_lists_only_hosts_that_answered() -> None:
    run = parse_nmap_xml((RECORDED / "recorded_discovery.xml").read_bytes())
    assert run.finished
    up = {host.address: host.reason for host in run.hosts if host.up}
    assert set(up) == {f"172.28.0.{n}" for n in (10, 11, 20, 21, 30, 31, 32, 53)}
    assert set(up.values()) <= {"syn-ack", "conn-refused"}
    # 172.28.0.77 and .78 do not exist; without -v Nmap does not print them at all.
    assert run.host("172.28.0.77") is None


def test_port_scan_identifies_every_lab_service() -> None:
    run = parse_nmap_xml((RECORDED / "recorded_ports.xml").read_bytes())
    found = {
        (host.address, s.port): (s.name, s.product, s.version, s.cpe23)
        for host in run.hosts
        for s in host.services
    }
    assert found[("172.28.0.10", 80)][:3] == ("http", "Apache httpd", "2.4.49")
    assert found[("172.28.0.11", 80)][:3] == ("http", "nginx", "1.18.0")
    assert found[("172.28.0.21", 21)][:3] == ("ftp", "vsftpd", "3.0.3")
    assert found[("172.28.0.30", 6379)][1] == "Redis key-value store"
    assert found[("172.28.0.31", 27017)][1] == "MongoDB"
    assert found[("172.28.0.32", 11211)][1] == "Memcached"
    assert found[("172.28.0.10", 80)][3] == ("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",)

    ssh = next(s for s in run.host("172.28.0.20").services if s.port == 22)  # type: ignore[union-attr]
    assert ssh.product == "OpenSSH"
    assert ssh.version.startswith("9.2p1 Debian")  # distro build: fixes may be back-ported
    assert ssh.detection == "probed"
    # NVD stores the OpenSSH portable suffix in the update field; the OS CPE is dropped.
    assert ssh.cpe23 == ("cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*",)


def test_ipv6_host() -> None:
    run = parse_nmap_xml((RECORDED / "recorded_ports_ipv6.xml").read_bytes())
    host = run.host("fd00:28::10")
    assert host is not None
    assert [(s.port, s.product) for s in host.services] == [(80, "Apache httpd")]
