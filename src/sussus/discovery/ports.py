"""Port knowledge for the fallback connect scanner.

This is a hand-curated list, NOT Nmap's frequency data (``nmap-services`` is
part of Nmap and is not copied here). The ports were picked because they
matter for a vulnerability scan of an internal network: web, remote
administration, file sharing, mail, databases and the services that are
commonly left without authentication. "top-N" therefore means "the first N
of this list" and can never mean more than the list holds; the scanner says
so in its description and in the host note.

Names follow the vocabulary Nmap uses for the detected protocol (``http``,
``microsoft-ds``, ``ms-wbt-server``) so that both engines label a service the
same way. A name from this table is only a convention for the port number:
it says nothing about what is actually listening.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from sussus.scan.plan import PortSpec

# (port, conventional protocol name), most common first. One table keeps the
# scan order and the names from drifting apart.
_COMMON: Final[tuple[tuple[int, str], ...]] = (
    # The services found on almost every network.
    (80, "http"),
    (443, "https"),
    (22, "ssh"),
    (21, "ftp"),
    (23, "telnet"),
    (25, "smtp"),
    (53, "domain"),
    (445, "microsoft-ds"),
    (139, "netbios-ssn"),
    (135, "msrpc"),
    (3389, "ms-wbt-server"),
    (110, "pop3"),
    (143, "imap"),
    (3306, "mysql"),
    (8080, "http"),
    (8443, "https"),
    (993, "imaps"),
    (995, "pop3s"),
    (587, "submission"),
    (465, "smtps"),
    (111, "rpcbind"),
    (5900, "vnc"),
    (1433, "ms-sql-s"),
    (5432, "postgresql"),
    # Services that are often reachable without authentication.
    (6379, "redis"),
    (27017, "mongodb"),
    (9200, "http"),  # Elasticsearch REST API
    (11211, "memcached"),
    (2375, "docker"),
    (2376, "docker"),
    (2049, "nfs"),
    (873, "rsync"),
    (5901, "vnc"),
    (5902, "vnc"),
    (5903, "vnc"),
    # Directory services, remote administration, common web alternatives.
    (1521, "oracle-tns"),
    (389, "ldap"),
    (636, "ldaps"),
    (88, "kerberos-sec"),
    (5985, "winrm"),
    (5986, "winrm"),
    (8000, "http"),
    (8888, "http"),
    (8081, "http"),
    (8008, "http"),
    (5000, "http"),
    (3000, "http"),
    (9090, "http"),
    (9000, "http"),
    (10000, "webmin"),
    (1723, "pptp"),
    (179, "bgp"),
    (199, "smux"),
    (113, "ident"),
    (119, "nntp"),
    (548, "afp"),
    (554, "rtsp"),
    (631, "ipp"),
    (515, "printer"),
    (9100, "jetdirect"),
    (512, "exec"),
    (513, "login"),
    (514, "shell"),
    # Application servers, message brokers, cluster and management planes.
    (81, "http"),
    (82, "http"),
    (591, "http"),
    (593, "http-rpc-epmap"),
    (990, "ftps"),
    (992, "telnets"),
    (902, "vmware-auth"),
    (1080, "socks"),
    (1099, "rmiregistry"),
    (1883, "mqtt"),
    (8883, "mqtts"),
    (2181, "zookeeper"),
    (2222, "ssh"),
    (2121, "ftp"),
    (2323, "telnet"),
    (2379, "etcd-client"),
    (2380, "etcd-server"),
    (3128, "http-proxy"),
    (3260, "iscsi"),
    (3268, "ldap"),  # Active Directory global catalogue
    (3269, "ldaps"),
    (3632, "distccd"),
    (3690, "svn"),
    (4369, "epmd"),
    (4443, "https"),
    (4848, "http"),  # GlassFish administration
    (5060, "sip"),
    (5061, "sips"),
    (5222, "xmpp-client"),
    (5269, "xmpp-server"),
    (5357, "wsdapi"),
    (5601, "http"),  # Kibana
    (5672, "amqp"),
    (5671, "amqps"),
    (15672, "http"),  # RabbitMQ management
    (5800, "vnc-http"),
    (5984, "http"),  # CouchDB
    (6000, "x11"),
    (6443, "https"),  # Kubernetes API server
    (6667, "irc"),
    (7001, "http"),  # WebLogic
    (7002, "https"),
    (7443, "https"),
    (7474, "http"),  # Neo4j
    (8009, "ajp13"),
    (8082, "http"),
    (8086, "http"),  # InfluxDB
    (8088, "http"),
    (8090, "http"),
    (8161, "http"),  # ActiveMQ web console
    (8200, "http"),  # HashiCorp Vault
    (8291, "winbox"),
    (8500, "http"),  # Consul
    (8834, "https"),  # Nessus
    (9042, "cassandra"),
    (9092, "kafka"),
    (9300, "elasticsearch-transport"),
    (9418, "git"),
    (9443, "https"),
    (10250, "https"),  # kubelet
    (27018, "mongodb"),
    (61616, "activemq"),
    # Less common, but a finding in itself when exposed.
    (464, "kpasswd"),
    (2000, "cisco-sccp"),
    (2082, "http"),  # cPanel
    (2083, "https"),
    (2086, "http"),  # WHM
    (2087, "https"),
    (2525, "smtp"),
    (4505, "salt-master"),
    (4506, "salt-master"),
    (4786, "smart-install"),
    (5555, "adb"),
    (7547, "cwmp"),
    (502, "modbus"),
    (102, "iso-tsap"),
    (5044, "lumberjack"),
    (6380, "redis"),
    (8069, "http"),  # Odoo
    (8123, "http"),  # Home Assistant, ClickHouse
    (9091, "http"),
    (9093, "http"),
    (32400, "http"),  # Plex
    (3299, "saprouter"),
    (8140, "https"),  # Puppet
    (5433, "postgresql"),
    (8983, "http"),  # Solr
    (1414, "ibm-mq"),
)

COMMON_TCP_PORTS: Final[tuple[int, ...]] = tuple(port for port, _ in _COMMON)

# Names for ports outside the scan list that an explicit port list may hit.
_EXTRA_NAMES: Final[Mapping[int, str]] = MappingProxyType(
    {
        **dict.fromkeys(range(9101, 9108), "jetdirect"),
        137: "netbios-ns",
        1434: "ms-sql-m",
        5904: "vnc",
        5905: "vnc",
        8181: "http",
        8880: "http",
        9001: "http",
        27019: "mongodb",
        # CouchDB's HTTPS port (CouchDB docs, config/http.rst, "[ssl] enable").
        6984: "https",
        # Consul's HTTPS API, disabled by default (Consul docs, reference/
        # architecture/ports: "HTTPS ... 8501 ... Disabled").
        8501: "https",
    }
)

PORT_NAMES: Final[Mapping[int, str]] = MappingProxyType({**_EXTRA_NAMES, **dict(_COMMON)})

# Ports where the connect scanner may send its single ``HEAD /`` request when
# the server stays silent: by convention they carry plain HTTP, and a HEAD
# request is read-only for anything that does speak HTTP.
PLAIN_HTTP_PORTS: Final[frozenset[int]] = frozenset(
    {
        80,
        81,
        591,
        2375,
        3000,
        5000,
        5601,
        5984,
        7001,
        8000,
        8008,
        8080,
        8081,
        8088,
        8888,
        9000,
        9090,
        9200,
        15672,
    }
)

# Ports where the connect scanner may try one TLS handshake when the server
# stays silent: by convention they carry HTTPS, so a ClientHello is what any
# client sends there first. A completed handshake sets ``Service.tls``, and
# the checks then speak HTTPS to the port instead of plain HTTP.
TLS_HTTP_PORTS: Final[frozenset[int]] = frozenset(
    port for port, name in PORT_NAMES.items() if name == "https"
)

# Ports that must never receive a single byte from a scanner that does not
# speak their protocol: raw-print ports put whatever arrives on paper, and
# the LPD port can queue a job from a short request.
NEVER_SEND_PORTS: Final[frozenset[int]] = frozenset({515, *range(9100, 9108)})


def resolve_ports(spec: PortSpec) -> tuple[int, ...]:
    """The exact ports to try for ``spec``, in scan order.

    An explicit list is honoured exactly. ``top-N`` is the first N entries of
    the curated list, or all of it when N is larger: the scanner does not
    pretend to know more "common" ports than it does. The ports the checks are
    for come after them.
    """
    if spec.top is not None:
        return tuple(dict.fromkeys((*COMMON_TCP_PORTS[: spec.top], *spec.ports)))
    return spec.ports
