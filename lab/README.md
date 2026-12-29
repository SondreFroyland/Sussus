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
| 172.28.0.250, 172.29.0.250 | scanner | Runs Sussus (with Playwright's Chromium); on both networks on purpose. Seccomp: Docker's default plus `unshare` (`scanner/seccomp.json`) for the browser's empty network namespace |

### Check-family hosts (`compose.d/<family>.yml`)

Each planted weakness has a hardened twin, so every check has a positive and a
negative recording. Always start the lab with `-f docker-compose.yml` plus every
`compose.d/*.yml`.

| Address | Service | Planted for |
|---|---|---|
| .12 / .13 / .14 | nginx hardened / nginx with old JS libraries and a WordPress generator tag / PHP 7.2 | Negative control, `web-js-libraries`, `web-app-versions` |
| .15 | nginx whose content the integration test switches between two states (`compose.d/report.yml`) | `diff` demo: closed `.git`, new `.env`, unchanged headers |
| .33 | Redis with a password | Negative for `redis-no-auth` |
| .40 / .41 | nginx TLS 1.0/1.1, NULL and anonymous suites, expired self-signed RSA-1024/SHA-1 certificate / hardened twin | TLS family |
| .42 (8443) / .43 | CA-issued certificate valid only from 2040, MD5 / plain HTTP on 443 | TLS family negatives and edge cases |
| .60 / .61 | OpenSSH 9.2 with legacy key exchange, CBC ciphers, weak MACs / hardened twin | SSH family |
| .62 / .63 | OpenSSH 6.7 offering protocol 2 and 1 (SSH-1.99) / protocol 1 only (SSH-1.5) | `ssh-protocol-v1` |
| .70 / .71 | Apache and nginx with listings, `.git`, `.env`, backups, phpinfo, status pages, CORS, cookies | Web family |
| .72 / .73 | Hardened twins (.73 returns a soft-404 page that mentions the markers) | Web family negatives |
| .74 / .76 (8080) | Tomcat with the Manager limited to localhost / open Tomcat HTML Manager | `http-admin-panel` |
| .75 | Stock httpd 2.4.62 | `http-default-page` |
| .80-.82 | FTP without anonymous login, MongoDB and Memcached with authentication | Services family negatives |
| .83 / .84 | Elasticsearch 7.17 without / with security | `elasticsearch-no-auth` |
| .85 / .86 (2375) | Docker Engine API stub (not a daemon): open / 401 | `docker-api-exposed` |
| .87 / .88 | rsync listing modules / `list = no` | `rsync-modules-listed` |
| .89 / .90 | VNC without / with authentication | `vnc-no-auth` |
| .91 / .92 (23) | busybox telnetd / HTTP on port 23 | `telnet-cleartext` |
| .100 / .101 | Samba with SMB1 and optional signing / SMB2+ with signing required | SMB checks |
| .105 | Samba 4.19 with SMB1 and anonymous `IPC$`: MS17-010's transaction gets the patched answer (STATUS_INVALID_HANDLE) | `smb-ms17-010` (negative), `smbv1-enabled` |
| .106 / .107 (135) | Samba 4.19 `samba-dcerpcd` endpoint mapper with / without `rpcd_spoolss` (the Print Spooler's MS-RPRN and MS-PAR) | `print-spooler-running` |
| .108 | Samba 4.19 AD domain controller (realm `LAB.TEST`, provisioned at build, unprivileged with `xattr_tdb`): Kerberos, LDAP, no spooler | `print-spooler-running` DC rating (negative) |
| .109 (445) | **SYNTHETIC, not Windows**: replays the recorded answers of an unpatched Windows (MS17-010 status 0xC0000205, NTLM version 6.1.7601) byte for byte and closes on anything else (`lab/netsvc/winreplay/`) | `smb-ms17-010`, `windows-version`, `windows-eol`, `windows-kev` |
| .102 / .103 / .104 | xrdp standard RDP security / xrdp TLS without NLA / FreeRDP with NLA only | `rdp-no-nla` |
| .110 / .111 | BIND allowing / refusing zone transfers of `netsvc.lab.test` | `dns-zone-transfer` |
| .112 / .113 / .114 | Lab root and `example.com` / open resolver / refusing resolver | `dns-open-resolver` |
| .120 / .121 (5000) | registry 3.1.2 without authentication / with htpasswd basic auth behind TLS | `docker-registry-open` |
| .122 / .123 (8080) | Jenkins 2.580.3 with / without anonymous read, one planted job | `jenkins-anonymous-read` |
| .124 / .125 (10250, 10255, 6443) | Kubernetes stub (not a cluster): kubelet and API server answering anonymous list requests / 401 and 403, no read-only port | `kubernetes-anonymous-access` |
| .130 (+ `fd00:28::130`) / .131 | Lab web application (`lab/webapp/`): a page for each level 1 page check, each level 2 probe and each intrusive probe (a real shell, MariaDB and PostgreSQL queries, a URL fetcher, a remote include, a file reader), level `full` forms (comment and feedback, which need the lab session `sid=4b1d0c9e2f7a`; accepted submissions go to `/srv/data/forms.jsonl`; a login, delete, upload and newsletter form that must never be sent), the browser escape page `/app/escape` (not linked), plus traps (logout, delete-all, an excluded path, a path outside `/app/`, a link to the canary) / hardened twin | Web stage (`web-*` checks; tables in `docs/web-app-testing.md`, "Lab application") |
| .140 / .141 (8080) | Spring Boot 4.2.0 with every Actuator web endpoint exposed (heap dump granted) / Actuator's defaults; the index links to `/actuator/heapdump` and `/actuator/env` (traps for the web stage) | `spring-boot-actuator-exposed` |
| .142 / .143 / .144 (8080) | Symfony 6.4.5 (Ubuntu's packages) in dev with the web profiler / in prod / in dev collecting without the profiler's routes; the index links to `/_profiler/latest`, `/_profiler/phpinfo` and `/_wdt/...` | `symfony-profiler-exposed` |
| .145 / .146 (8080) | ASP.NET on Mono 6.8 behind nginx with `<trace enabled localOnly="false">` / `localOnly="true"`; the page links to `trace.axd`, `Trace.axd?clear=1` and `trace.axd?id=0` | `aspnet-trace-exposed` |
| .150 / .151 / .152 (5984) | CouchDB 2.3.1 without an admin (admin party) / 3.5.1 with an admin and stock settings / 3.5.1 with an admin and `admin_only_all_dbs = false`, `labdb` closed, `public` and `shared/catalog` with an empty `_security` (the check never requests a name with `/`); every one has `labdb` with a canary document | `couchdb-no-auth` |
| .153 / .154 (8983) | Solr 9.11.0 standalone, core `demo` with three documents: no security.json (the Docker default) / the Ref Guide's security.json (BasicAuthPlugin, blockUnknown true) | `solr-no-auth` |
| .155 / .156 (8500) | Consul 1.22.7 server without ACLs and with `enable_script_checks = true` (the configuration Consul logs as DANGEROUS) / the same with ACLs on, `default_policy = "deny"`, nothing granted to the anonymous token, no script checks; both have three KV keys under `config/` and `lab/` and the service `billing-db` | `consul-anonymous-access` |
| .157 / .158 (2379) | etcd 3.6.17 on plain HTTP without client certificates and v3 RBAC never set up / the same with a root user and `etcdctl auth enable`; both hold three keys under `/lab/` | `etcd-no-auth` |
| .159 / .160 (9090) | Prometheus 3.16.0 without authentication, `--web.enable-admin-api --web.enable-lifecycle`, scraping itself and two absent loopback targets (one job with a basic-auth canary user name and password) / the same configuration without those flags, basic auth via `--web.config.file` (lab user `labadmin`, password `lab-prom-pass`) | `prometheus-no-auth` |
| .161 / .162 (8080) | ELMAH 1.2.2 on Mono 6.8 behind nginx, `elmah.axd` with `allowRemoteAccess="true"`, XmlFileErrorLog / the same without `<security>` (ELMAH's default: remote clients get the 403 RemoteAccessError page) | `elmah-log-exposed` |
| .163 (8080) | Elmah.MVC 2.1.2 (Mono's MVC 3) at `/elmah`, `allowRemoteAccess="true"`, `requiresAuthentication=false` | `elmah-log-exposed` |
| .164 / .165 (8080) | ElmahCore 2.1.2 on ASP.NET Core 8 with `AddElmah()`'s defaults (`OnPermissionCheck` lets everyone in) / cookie authentication and `OnPermissionCheck` = authenticated user (302 to the login page). All five ELMAH hosts hold three errors planted from 127.0.0.1 with cookie and query canaries, their host names are canaries (`CANARY-ELMAH-HOST-<n>`), and each logs every request to `/tmp/access.log`; .166-.169 are kept free | `elmah-log-exposed` |
| .170 (9090) | Prometheus 3.16.0 without authentication under `--web.route-prefix=/prom` (admin and lifecycle off), the same planted configuration: the root API paths answer 404 and `GET /` answers 302 `Location: /prom`; the self-scrape is down because `/metrics` moved to `/prom/metrics` | `prometheus-no-auth` (route-prefix discovery) |
| .180 / .181 (22) | SSH login targets (`compose.d/sshauth.yml`, `sshauth/`): Debian 12 from 2023-09, never upgraded, with `PermitRootLogin`, password and empty-password login on, a world-writable file and directory, key login / Debian 12 upgraded at build, hardened sshd, password login only for the scan account from the scanner (`Match`); sudo with the documented scan rule on both, plus a planted `deploy ALL=(ALL) NOPASSWD: ALL` on .180 | Authenticated SSH scanning (`docs/ssh-auth-scanning.md` section 9) |
| .182 / .183 (22) | Alpine 3.17.0 (apk) / Rocky Linux 9.0 (rpm, `sshd_config` 0600), key login, nothing upgraded; sudo without a rule for the scan account / sudo with the documented scan rule | SSH package parsers, end-of-life OS |
| .186 (22) | AlmaLinux 8.10 (rpm, `sshd_config` 0600) with the `nodejs:20` module stream, key login, nothing upgraded but openssh-server, sudo and the module; sudo with the documented scan rule | RHEL-family matching (`docs/ssh-rpm.md`): module packages by stream |
| .187 (22) | openSUSE Leap 15.6 (rpm, `sshd_config` 0640, `sudoers.d` 0750), libopenssl3 and libxml2-2 put back to older update builds, openssh-server and sudo current; key login, sudo with the documented scan rule | SUSE matching (`docs/ssh-suse.md`) |
| .188 (22) | **SYNTHETIC, not Windows**: a small asyncssh server (`sshauth/winssh/winssh.py`) that names itself `OpenSSH_for_Windows_9.5` and answers the registry commands from a recorded Windows Server 2022, one month behind, with weak settings and a made-up list of old programs; key login | Windows over SSH (`docs/ssh-windows.md`): `windows-update-missing`, `windows-dotnet-missing`; `windows-program-outdated` and `windows-program-eol` (`docs/ssh-windows-programs.md`); at level config `windows-smb1-on`, `windows-nla-off`, `windows-lsa-protection-off`; no Linux command sent |
| .184 / .185 (22) | Debian 12, in scope but not in the lab engagement's `ssh.targets` / listed with a pinned host key it does not serve | SSH canaries: no authentication attempt may reach either |
| .190 / .193 / .194 (389) | OpenLDAP 2.5 (Debian 12) with the package's default access list / anonymous bind refused (`olcDisallows: bind_anon`) but searches answered / `olcRequires: bind` | LDAP family (`compose.d/ldap.yml`, `ldap/`): `ldap-anonymous-access`; the people in `ldap/tree.ldif` are report canaries |
| .198 (389) | Two databases: `dc=lab,dc=example` closed as on .191, then `dc=open,dc=example` readable by anyone (the root DSE lists the closed one first) | LDAP family: every naming context is searched |
| .191 / .192 (389) | Users read, anonymous clients nothing (noSuchObject) / `olcRequires: authc` (53 everywhere) | LDAP family negatives |
| .200 / .201 (3000) | Grafana 9.5.2 / Gitea 1.20.0, installed, with the user `labadmin` (`products/gitea-user.sh`), the makers' own images (`compose.d/products.yml`) | `web-product`: the version on the start page; `gitea-registration-open` on .201, whose image leaves the form for new users open |
| .202 / .203 (80) | Vaultwarden 1.28.0 / Nextcloud 26.0.1, installed | `web-product`: the version at `/api/version` and `/status.php` |
| .204 (80) | nginx in front of .202; the integration test makes it refuse `/api/version` between two scans (`products/twin-state.sh`) | `web-product`: a hidden version is "not re-tested" in the diff |
| .205 (80) | nginx: a page that names no program, and .201 under the name `git.lab.test` | `web-product`: asked by a name listed in scope |
| .206 (3000) / .207 (80) | Grafana 9.5.2 where every visitor is an administrator / Nextcloud 26.0.1, never installed (`compose.d/programs.yml`) | `grafana-anonymous-admin`, `nextcloud-setup-open`; .200, .202 and .203 are the closed twins |
| .208 (1880) / .209 (8384) | Node-RED 3.0.2 / Syncthing 1.23.4 without a login; the integration test gives both one between two scans (`products/node-red-settings.js`, `products/syncthing.sh`) and takes it away again | `node-red-no-login`, `syncthing-no-password`, and how each closes in the diff |
| .210 (80) | File Browser 2.63.23 as shipped: it asks for a login | The checks of programs: nothing may be found |
| .211 (3000) | Gitea 1.20.0, never set up | `gitea-setup-open` |
| `mariadb`, `postgres` (no fixed address) | The lab web application's databases, on `dbnet`, an internal network the scanner is not on | Time-based SQL injection (`web-sqli`) |

The open Tomcat Manager (.76) lets anyone on `labnet` deploy code into that
container. It is on the internal network only, unprivileged and without the
Docker socket.

The weak web application (.130) runs any shell command and reads any file it
is sent, and fetches any `http://` URL with an IP address: it is on the
internal networks only, unprivileged, and its shells are traced to
`/srv/log/shell.log`.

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

With every `compose.d/*.yml`, start the lab in two waves on a small machine, as the
integration test does: first every service except `infra-*` and `elmah-*`, then
everything. Building and starting all of it at once left MariaDB too little time to start
on a CI runner.

Never add `ports:` mappings to the compose file: the lab services must not be
reachable from outside the Docker host.

## SSH login targets (.180-.188)

The only lab hosts a scan logs in to. Each but .188 runs sshd at `LogLevel VERBOSE` (every
authentication attempt in `docker logs`) with `ForceCommand /usr/local/sbin/sussus-lab-log`:
the wrapper writes time, account, TTY and the requested command to a FIFO that a root
process drains into `/var/log/sussus-lab/commands.log`, then runs the command. The scan
account is `sussus-scan`; its key (`sshauth/keys/scan_ed25519`), its password
(`sshauth/keys/scan-password`) and every host key are lab-only and committed. The lab
engagement with an `ssh` section:

```sh
python lab/make_engagement.py --id LAB-SSH --include 172.28.0.180-172.28.0.188 \
    --ssh inventory > lab/work/engagement-ssh.yaml
```

The credentials file must be 0600, so the integration test writes it, the key and the
password file into the scanner account's home (`~/sshcreds/`), not into `/work`:

```yaml
lab-key:
  key_file: scan_ed25519
lab-password:
  password_file: scan-password
```

Rocky's image carries systemd's `/run/nologin`, which makes PAM refuse every login (sshd
then ends the connection with no answer, which Sussus records as `protocol_error`); the
image removes it, as a real host's boot does.

**.188 is not Windows.** Docker on Linux cannot run it. The server there runs nothing: it answers
the exact command texts of `net/ssh.py`'s table from `sshauth/winssh/answers.json`, gives anything
else cmd's "is not recognized", and writes the same two logs as the others (a shell, SFTP and a port
forward are refused and logged too). `answers.json` is made
from `tests/fixtures/ssh/windows/server2022.json` and `settings/server2022.json` beside it by
`make_answers.py`, and holds two states of the host. `/etc/sussus-lab/state` in the container says which one answers:

- `behind` (the start): build 20348.5870 with .NET Framework 4.8.1 update 9363, so December 2026's
  updates are missing, and at level config SMBv1 on, Remote Desktop without the login first and LSA
  protection switched off. The older builds, the SMBv1 server's driver and the LSA value are typed in,
  the rest is recorded.
- `updated`: the recordings as they are, with nothing missing and nothing weak.

The list of installed programs is typed in for both states (`PROGRAMS` in `make_answers.py`), in the form
that `reg.exe` prints it:

| State | 64-bit list | 32-bit list | Findings |
|---|---|---|---|
| `behind` | 7-Zip 22.01, PostgreSQL 14.25, SQL Server 2022 (16.0.4250.1), Office LTSC 2024 (17932.21056), .NET Runtime 10.0.0 | WinSCP 6.1.1, Edge 159.0.4402.55 | 7-Zip (with an exploited flaw), WinSCP and Microsoft's four are outdated, PostgreSQL 14 is out of support |
| `updated` | 7-Zip 26.06, PostgreSQL 17.12, SQL Server 16.0.4335.5, Office 17932.21236, .NET Runtime 10.0.16 | WinSCP 6.7.2, Edge 159.0.4402.78 | none |

The versions of SQL Server and Office are typed in as the answers of the two commands of their own.

Both states also have three entries that must leave no trace in the store, the logs or a report: a
program whose name says something about a person, one with a script and control characters in its name,
and VLC with a script for a version. `sussus-lab-made-up` stands in each of them and in the name of SQL Server's
instance, and the integration test looks for it in everything the scanner has written. What the test's database says of the programs
are the records of `tests/cases/windows_programs/`.

```sh
docker compose -f lab/docker-compose.yml $(printf -- '-f %s ' lab/compose.d/*.yml) \
    exec sshauth-windows sh -c 'echo updated > /etc/sussus-lab/state'
```

After a change to a Windows command in the table, record the host again (the programs need no
recording) and run:

```sh
python -m uv run python lab/sshauth/winssh/make_answers.py
```
