# Sussus lab

Deliberately weak services on an isolated Docker network, used for integration
tests and demonstrations. Scan nothing else with these files.

Verified on 2026-12-02 (Docker 26.1.5 in WSL2 Debian 13): all containers start,
the scanner has no route out (`Network is unreachable`), lab DNS answers only
for `lab.test`, and both canaries log a deliberate connection (ARP + TCP SYN).

## Networks

| Network | Subnet | Role |
|---|---|---|
| `labnet` | 172.28.0.0/24, fd00:28::/64 | In scope. `internal: true`, no route out |
| `outside` | 172.29.0.0/24 | Out of scope. Holds the canary |

## Hosts

| Address | Service | Purpose |
|---|---|---|
| 172.28.0.10, fd00:28::10 | Apache httpd 2.4.49 | Version detection, later CVE matching |
| 172.28.0.11 | nginx 1.18.0 | Redirects out of scope (`/out`, `/out-name`, `/excluded`, `/out-https`) and in scope (`/in`) |
| 172.28.0.20 | OpenSSH (Debian 12) | Banner with distro suffix (back-port case) |
| 172.28.0.21 | vsftpd, anonymous | Planted weakness for phase 4 |
| 172.28.0.30 | Redis 6.2, no auth | Planted weakness for phase 4 |
| 172.28.0.31 | MongoDB 4.4, no auth | Planted weakness for phase 4 |
| 172.28.0.32 | Memcached 1.6 | Planted weakness for phase 4 |
| 172.28.0.53 | dnsmasq | Lab DNS, no upstream |
| 172.28.0.99, fd00:28::99 | canary `excluded` | In the subnet but in `scope.exclude` |
| 172.29.0.66 | canary `outside` | Out of scope |
| 172.28.0.250, 172.29.0.250 | scanner | Runs Sussus; on both networks on purpose |

More planted weaknesses (weak TLS, SMBv1, zone transfer, exposed files, …)
are added in phase 4 together with the checks that find them.

## The canaries

`canary/canary.py` sniffs at the link layer and writes one JSON line per packet
addressed to it (TCP, UDP, ICMP, ARP and neighbour solicitations) to the
`canary-log` volume. The scanner is attached to the `outside` network so it
*could* reach the canary; a test first proves the canary logs a deliberate
connection, then requires silence during a scan. Without that positive
control, an empty log would prove nothing.

## Use

```sh
mkdir -p lab/work
python lab/make_engagement.py > lab/work/engagement.yaml
docker compose -f lab/docker-compose.yml up -d --build
docker compose -f lab/docker-compose.yml exec scanner \
    sussus scan /work/engagement.yaml --confirm-authorization LAB-LOCAL-001
# audit log and scan data stay in the container: /home/sussus/audit, /home/sussus/engagements
docker compose -f lab/docker-compose.yml down -v
```

Never add `ports:` mappings to the compose file: the lab services must not be
reachable from outside the Docker host.
