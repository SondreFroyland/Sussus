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

**To do (phase 2 lab):** record real output from the Docker lab for each case
(privileged and unprivileged, IPv4 and IPv6, UDP, host timeout, a killed run) and add it
next to these files. Where recorded output disagrees with a hand-written fixture, the
recorded output is right and the parser must follow it.
