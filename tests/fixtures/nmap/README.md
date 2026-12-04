# Nmap XML fixtures

These files are **hand-written**. Nmap was not installed on the machine where the
parser was developed, so none of them is recorded output.

They were written from:

- the official DTD, <https://svn.nmap.org/nmap/docs/nmap.dtd> (element names, attribute
  names, element order);
- the Nmap source that writes the XML (`xml.cc`, `output.cc`, `nmap.cc`), for details the
  DTD does not state: the document prologue, how control characters are escaped, that
  `--open` leaves out hosts without open ports, and that a timed-out host has
  `timedout="true"` and no `<ports>`.

Values such as service names, version strings, reasons and timings are plausible but
invented.

| File | Represents |
|---|---|
| `discovery.xml` | `-sn` sweep of five addresses, three up and two down. Down hosts are only printed with `-v`, which Sussus does not pass; they are included to exercise the parser. |
| `ports_tcp.xml` | Unprivileged `-sT -sV` scan: probed services with CPEs, one `tunnel="ssl"`, one port-table guess. |
| `ports_ipv6.xml` | Privileged `-6 -sS -sV` scan of an IPv6 host with a MAC address and a PTR name. |
| `host_timeout.xml` | Host that hit `--host-timeout`. |
| `udp.xml` | `-sU -sV` of the fixed UDP list: open, closed and `open|filtered` ports. Port 161 is absent on purpose: Nmap cannot probe it without sending the SNMP community string `public` (see `UDP_PORTS` in `sussus.net.nmap`). |
| `no_open_ports.xml` | `--open` scan of a host with nothing open: no `<host>` element at all. |
| `truncated.xml` | Output cut off in the middle of the second host, as when Nmap is killed. |

## `recorded/`

Real Nmap output, written by Nmap itself with `-oX`. `recorded_discovery.xml`,
`recorded_ports.xml` and `recorded_ports_ipv6.xml` come from Nmap 7.93 scanning the lab.
The two `servicefp` files come from Nmap 7.94SVN (2026-12-04), for services `-sV` does
not recognise:

| File | Command and targets |
|---|---|
| `recorded_servicefp_infra.xml` | `nmap -sT -sV -Pn -n -p 8983,8500,9090 172.17.0.2-4 -oX ...` against the lab's images `infra-solr-open` (Solr 9.11.0), `infra-consul-open` (Consul 1.22.7) and `infra-prometheus-auth` (Prometheus 3.16.0, basic auth), each run alone on Docker's default bridge. The closed ports are the other two ports on each host. |
| `recorded_servicefp_stubs.xml` | `nmap -sT -sV -Pn -n -p 18443,17777 127.0.0.1 -oX ...` against two Python stubs: TLS that answers any request with a bare `302` (`Location`, `X-Frame-Options`), and a line protocol that greets with `* QZX ready` and answers every line with an error. |

**To do (phase 2 lab):** record real output from the Docker lab for each case
(privileged and unprivileged, IPv4 and IPv6, UDP, host timeout, a killed run) and add it
next to these files. Where recorded output disagrees with a hand-written fixture, the
recorded output is right and the parser must follow it.
