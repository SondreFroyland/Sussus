"""Parser against output recorded from real Nmap (7.93 for the lab, 7.94SVN for servicefp).

Re-record with the commands in tests/fixtures/nmap/README.md when the lab changes.
"""

from __future__ import annotations

from pathlib import Path

from sussus.discovery.models import Service
from sussus.discovery.nmap_xml import parse_nmap_xml
from sussus.engagement.web import Origin
from sussus.plugins.loader import load_plugins
from sussus.web.stage import is_web_service, service_origin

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


def _services(name: str) -> dict[tuple[str, int], Service]:
    run = parse_nmap_xml((RECORDED / name).read_bytes())
    assert run.finished
    assert run.warnings == ()
    return {(host.address, s.port): s for host in run.hosts for s in host.services}


# The generic HTTP checks select by name; they must run on these services.
GENERIC_HTTP = {"http-admin-panel", "http-security-headers", "http-exposed-git"}


def test_unmatched_http_services_are_named_http() -> None:
    """Solr 9.11, Consul 1.22 and Prometheus 3.16 with basic auth (the lab's infra images):
    Nmap 7.94SVN -sV finds no match and falls back to the port table (unknown, fmtp,
    zeus-admin), but every fingerprint starts its answers with an HTTP status line."""
    services = _services("recorded_servicefp_infra.xml")
    # Closed ports in the recording are not services.
    assert sorted(services) == [("172.17.0.2", 8983), ("172.17.0.3", 8500), ("172.17.0.4", 9090)]
    solr, consul, prometheus = (
        services[("172.17.0.2", 8983)],
        services[("172.17.0.3", 8500)],
        services[("172.17.0.4", 9090)],
    )
    assert (solr.name, solr.banner) == ("http", "HTTP/1.1 302")
    assert solr.extra_info == "no Nmap version match (Nmap name: unknown)"
    # The first answer in Consul's fingerprint is GenericLines' 400.
    assert (consul.name, consul.banner) == ("http", "HTTP/1.1 400")
    assert consul.extra_info == "no Nmap version match (Nmap name: fmtp)"
    assert (prometheus.name, prometheus.banner) == ("http", "HTTP/1.0 401")
    assert prometheus.extra_info == "no Nmap version match (Nmap name: zeus-admin)"
    for service in (solr, consul, prometheus):
        assert not service.tls
        assert (service.product, service.version, service.cpe23) == ("", "", ())
        assert (service.detection, service.confidence) == ("banner", 7)


def test_unmatched_https_and_non_http_services() -> None:
    """Loopback stubs: TLS with a bare 302 (Nmap: ssl/unknown), and a line protocol that
    is not HTTP (Nmap: sw-orion from the port table)."""
    services = _services("recorded_servicefp_stubs.xml")
    https = services[("127.0.0.1", 18443)]
    assert (https.name, https.tls, https.banner) == ("http", True, "HTTP/1.1 302")
    assert https.extra_info == "no Nmap version match (Nmap name: unknown)"
    other = services[("127.0.0.1", 17777)]
    assert (other.name, other.tls, other.banner, other.extra_info) == ("sw-orion", False, "", "")
    assert (other.detection, other.confidence) == ("table", 3)


def test_generic_http_checks_and_web_stage_select_renamed_services() -> None:
    plugins = load_plugins()
    infra = _services("recorded_servicefp_infra.xml")
    stubs = _services("recorded_servicefp_stubs.xml")
    port_checks = {
        8983: "solr-no-auth",
        8500: "consul-anonymous-access",
        9090: "prometheus-no-auth",
    }
    for (address, port), service in infra.items():
        selected = {plugin.meta.id for plugin in plugins if plugin.applies(service)}
        assert GENERIC_HTTP | {port_checks[port]} <= selected, port
        assert is_web_service(service)
        assert service_origin(address, service) == Origin("http", address, port)
    https = stubs[("127.0.0.1", 18443)]
    assert GENERIC_HTTP | {"https-hsts-missing"} <= {p.meta.id for p in plugins if p.applies(https)}
    assert service_origin("127.0.0.1", https) == Origin("https", "127.0.0.1", 18443)
    other = stubs[("127.0.0.1", 17777)]
    assert not {p.meta.id for p in plugins if p.applies(other)} & GENERIC_HTTP
    assert not is_web_service(other)
