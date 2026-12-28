# Recognising web products and their versions (design note)

Status: **approved by the owner on 2026-12-26**, every question answered as recommended (section 10).
**P1 and P2 are built** (sections 11 and 12). P3 has a note of its own,
[`web-weaknesses.md`](web-weaknesses.md), and so has P4, [`new-cves.md`](new-cves.md); both are built. Sections 1, 2 and 4 to 10 are the design as approved,
except that the table in section 4 follows what has been seen since, and that section 7 points to the new note.

Sussus can look up more than 450,000 CVEs in its local database, but only for products it can name.
Behind most web ports it sees "http" and nothing more. This note proposes that Sussus finds out
which program answers, reads its version where the program gives it to anyone who asks, and passes both
to the matching that already exists (`component_findings`).

"Measured" means run on 2026-12-26 in a cloud session: real programs in containers, Nmap 7.94, and a
database synced that day from every source this needs except the CVE List (GitHub's API refused it
there). The recognition figures come from a throwaway prototype, not from code in this repository.
Section 9 lists what was not checked.

## 1. Why

34 common self-hosted programs were run, most of them in versions about three years old, in two sets. The
first set was used to test the idea, the second to check it on programs the prototype had not seen.
Nextcloud is in both: not set up in the first, set up in the second.

| | First set, 14 | Second set, 20 |
|---|---|---|
| Program and version named by Sussus today | 0 | 1 (Syncthing, by Nmap) |
| Program named by the prototype, from `/` and the icon | 12 | 13 |
| Wrong program named by the prototype | 1 | 0 |
| Version readable without a login | 10 | 17 |
| CVE matches on those versions | 345 (38 critical, 3 exploited) | 507 (46 critical, 13 exploited) |

"Exploited" means listed in CISA's KEV catalogue. The versions were chosen to be old, so the CVE
counts show what is missed, not what a normal network holds.

**One example.** TeamCity 2022.10.2 gave no finding at all in today's scan. Its login page states the
version, and five CVEs that match it are known to be exploited. Among them is CVE-2024-27198, which
bypasses the login.

**How far it reaches.** Nmap's own product names and the existing checks cover products with 205 of
the 1,867 CVEs in KEV. With the library in section 3 that becomes 688. This is an upper bound: naming
a product is not the same as reading its version.

## 2. What is added

One new check, `web-product` (category `web`, severity Info), on every web service:

1. **Recognise.** Fetch `/` and the site's icon. Compare them with a library of recognisers, on this
   machine.
2. **Read the version.** If the product is in Sussus's own version table, send the one or two
   requests written there for that product.
3. **Match.** Hand over product and version as a `Component`. CVE, KEV, EPSS and end-of-life
   matching work as for the checks that already do this (Prometheus, CouchDB, WordPress).

The two sources of knowledge are kept apart on purpose:

| | Library (section 3) | Version table (section 4) |
|---|---|---|
| Written by | the Nuclei community | us, one row at a time |
| Holds | what a page looks like | which path to ask, and how to read the answer |
| Can cause a request | **no, never** | yes, the paths written in the row |
| Size | about 3,550 recognisers | 26 programs to start with |

So no path from the library is ever sent to a target. That is what makes it safe to use a large
library written by others.

## 3. The library

[`projectdiscovery/nuclei-templates`](https://github.com/projectdiscovery/nuclei-templates), MIT
licence, commit `954f5c5` (2026-12-26). It has 12,473 HTTP templates. Many are attacks, need POST or
try passwords. This note uses only the three folders that recognise products (`technologies`,
`exposed-panels`, `iot`), and only what they say about a page.

**Import rules.** A script turns the templates into one data file. A template is left out when it

- sends anything but GET or HEAD, or has a body, a payload, its own headers or a callback;
- uses a matcher or function outside a short list (words, regular expressions, status, icon hash);
- has a regular expression that `safe_regex` refuses, that Python cannot compile, or that starts
  with an unbounded repeat such as `.*`;
- was written for another path than `/` and has no text that names the product;
- is one of the lists of WordPress plugins and themes;
- does not name a program: web servers, frameworks, script libraries, hosted services, default pages
  (`tools/nuclei_left_out.txt`, chosen by reading all the names).

What is kept is only ever made narrower:

- **A way to match that says too little is dropped.** A text must name the product or hold at least 18 letters
  and digits. In the big collections, and for a template that asks for another page, it must name the product or
  be an icon. A vendor's name, or a word that three products share, does not name one.
- **Saying a name is not being it.** A bare name counts in the page's title only, as a whole word. The name of a
  picture, link or heading, a link to the product's site and a path like `/checker/` do not count. The start of a
  description counts only in a tag that names the program behind the page (`generator`).
- **An icon that several products have** proves only what their names have in common, or nothing.
- **Every repeat in a regular expression gets an upper bound**, so no page can make one slow.

| Measured | |
|---|---|
| Recognisers | 3,554 |
| Different names | about 3,200 (a program can have more than one) |
| Size of the data file | 588 KB, 126 KB compressed |
| Wrong names on the start pages recorded for the other checks | none |

The rules come from mistakes:

- **CouchDB was taken for Nacos.** The Nacos template looks for `"version":"1.2.3"` on Nacos's own
  path. On another page that text says nothing. Hence the rule about text that names the product.
- **Some regular expressions were slow** on a page written for it. Hence the upper bound. No new regex library is
  needed.
- **Calibre-Web was taken for Openfire**, because of `class="row justify-content-center"`, which any site built
  with Bootstrap can have. Hence the stricter rule for the collections.

**Kept in the repository, not downloaded.** The data file and Nuclei's licence text are committed,
and the file records the commit it came from. An update is a pull request that shows what changed.
Downloading it with `db sync` would let a stranger's edit change what a scan reports, without anyone
having read it (question 1).

## 4. The version table

Each row holds the product's CPE name, the text that must be on the page, where the version is, how
to read it, and what the answer must contain to count as this product. Each row below was read from the
running program without a login.

| Program | Where the version is | Seen on | Note |
|---|---|---|---|
| Grafana | start page; `/api/health` | 9.5.2; 13.4.1 | the newest leaves it out of the page |
| Gitea | start page | 1.20.0; 28.5.0 | |
| Metabase | `/auth/login` | 0.46.0; 0.66.3.4 | |
| Nexus Repository | start page | 3.50.0; 3.99.2 | |
| phpMyAdmin | start page (`?v=`) | 5.2.0; 5.2.3 | |
| Adminer | start page | 4.8.1; 6.3.2 | |
| Roundcube | start page (`rcversion`) | 1.6.1; 1.7.7 | written as `10601` |
| File Browser | start page | 2.23.0, 2.63.23 | |
| Syncthing | header `X-Syncthing-Version` on `/` | 1.23.4; 2.2.0 | |
| Portainer | `/api/status` | 2.18.4, 2.45.6 | |
| Jellyfin | `/System/Info/Public` | 10.8.9, 12.4.0 | |
| Nextcloud | `/status.php` | 26.0.1; 35.0.4 | must say `Nextcloud` |
| ownCloud | `/status.php` | 10.12.0; 10.16.8 | must say `ownCloud`; the CPE is `owncloud_server` |
| Vaultwarden | `/api/version` | 1.28.0, 1.38.0 | see below |
| n8n | start page; `/rest/settings` | 3.7.6; 1.0.0 | on the start page in Base64 |
| RabbitMQ | `/api/version` | 4.4.2 | from 4.x on |
| Alertmanager | `/api/v2/status` | 0.35.1 (0.25.0 read by hand) | the same answer holds its configuration |
| SonarQube | `/api/server/version` | 9.9.0; 26.12.0 | |
| Traefik | `/api/version` | 2.9.6; 3.8.3 | only when its API is open |
| Pi-hole | `/admin/api.php?versions` | 5.16.2 (core), 5.19 (web) | two products in NVD, both matched; 6 asks for its password |
| Sonarr | `/initialize.json`, `/initialize.js` | 4.0.20; 3.0.10 | **the same answer holds the API key** |
| Plex | `/identity` | 1.43.6 | |
| Jupyter | `/api` | 2.7.0; 2.21.3 | this is Jupyter Server, not Notebook |
| InfluxDB | header on `/ping` | 1.8, 2.6.1; 2.10.3 | |
| Node-RED | `/settings` | 3.0.2; 5.0.12 | |
| Vault | `/v1/sys/health` | 1.13.0 | 2.2.3 is not recognised, see section 12 |
| TeamCity | start page | 2022.10.2; 2026.3.1 | both as first started, on its page for the first start |
| Ollama | `/api/version` | 0.1.30; 0.40.26 | |

**No version without a login:** Keycloak, Home Assistant, AdGuard Home, Uptime Kuma, Gogs
and ActiveMQ. They are reported by name only.

What follows from this:

- **A row also recognises.** The library missed Nextcloud (in both sets), ownCloud, Sonarr, InfluxDB,
  Syncthing, ActiveMQ and Pi-hole. The first six name themselves in the start page or its headers, so
  their rows carry that text. ActiveMQ gets a row without a version. Pi-hole answers 403 on `/` and stays
  unrecognised there.
- **The product is confirmed before any lookup.** The library took Vaultwarden for Bitwarden, because
  Vaultwarden uses Bitwarden's web pages. Bitwarden's CVEs would then have been reported on the wrong
  program. The page also says "Vaultwarden", and a row wins over the library. Its
  `/api/config` also gives a Bitwarden version (2026.6.0 on Vaultwarden 1.38.0), which must not be read.
- **Only the version is kept.** The answer itself is never stored, logged or shown, because it can hold
  secrets, as Sonarr's does. Evidence is the path, the status and the version.
- **A version from the library** is used only when the recogniser reads it from `/` and has a CPE name
  that NVD knows. That covers up to 95 products without a request.

## 5. Findings, report and diff

- **`web-product`** gives one Info finding per program: "Grafana 9.5.2 recognised", confidence
  `probable`. Without a version it says so, and says how many of the product's CVEs are in KEV, as a
  reason to check by hand (question 4).
- **CVE findings** are `possible`, as for every version match.
- **One summary per program.** TeamCity alone gave 273 matches, which would drown the report. The
  HTML report gets a summary per program, as it has for packages (`report/packages.py`): how many, how
  many exploited, and the lowest version that none of them lists as affected. Findings in KEV or with
  EPSS of at least 0.1 keep their own place; the rest are folded. JSON and CSV keep every finding.
- **Existing checks go first.** A product whose version another check already reads (Prometheus, CouchDB,
  Solr, Consul, etcd, WordPress and the others in `web-app-versions`) gets no row. Finding ids are the same
  for the same CVE on the same port, so nothing is counted twice when Nmap names the product as well.
- **Diff must not call a hidden version fixed.** Today a CVE match closes when its check reported
  anything at all on that port. If someone blocks `/api/status`, Portainer is still recognised but has no
  version, and every CVE would read as closed. So the store gets a table `components` (schema 7:
  scan, host, port, product, version, check), and the diff closes a match only when the newer scan read a
  version for the same product.

## 6. The rules in ARCHITECTURE section 2

| Rule | How it holds |
|---|---|
| 1, scope | Everything goes through `ctx.http`. A redirect is followed only to the same host and port. An icon on another host is not fetched. |
| 3, detection only | GET only, no login, no POST. A row's path is fixed, reviewed by us, and must pass `request_refusal`. |
| No wordlists | No path is tried to see if something is there. A version path is sent only after the product was recognised (question 3). |
| 5, gentle | 2 to 5 requests to recognise (measured, redirects included). At most three candidate products and two paths each, so at most 6 more. The usual rate limits apply. |
| 6, local data | Matching a page against the library happens on this machine. Nothing is looked up online. |

The page is cut at 128 KB. The prototype read up to 600 KB and used 0.1 to 0.5 s of processor time on
most pages and up to 2.8 s on one, before the slow expressions were removed. On the 28 recorded pages
the final set used at most 0.08 s.

## 7. Phases

| Phase | Content | Done when |
|---|---|---|
| P1 | Import script, data file, `web-product` with names only, the rows' page texts included | Recordings of all 34 programs' start pages: at least 30 named, none wrong; the 28 pages in the fixtures give no wrong name |
| P2 | Version table, matching, summary in the report, schema 7 and the diff rule | A recording for each row; the lab finds Grafana, Gitea, Vaultwarden and Nextcloud with the right version, and a twin whose version path is blocked stays "not re-tested" in the diff |
| P3 | Weakness checks per product | [`web-weaknesses.md`](web-weaknesses.md), approved and built |
| P4 | New CVEs on known products without a new scan | [`new-cves.md`](new-cves.md), approved and built |

- **Lab:** a new family `lab/compose.d/products.yml`, `.200`-`.205`. TeamCity and the other large images
  are tested from recordings only.
- **Keeping the table true:** programs move their versions, as Grafana did. The weekly real-world check
  gets a job that starts the newest image of each program and compares the version Sussus reads with the
  image's own.
- **P3** was meant to use Nuclei's checks for weak settings and known flaws, only on products already recognised.
  They turned out not to be safe or right often enough: see [`web-weaknesses.md`](web-weaknesses.md), section 5.
- **P4** uses `components` and the package lists from SSH: after `db sync`, match them again and leave a
  notice about what is new. Nothing is sent to the targets.

## 8. What was considered and left out

- **Running Nuclei itself.** It opens its own connections, outside the scope guard, the rate limits and the
  audit log.
- **Only our own table, without the library.** It is simpler, and every CVE match in section 1 can be had
  that way. But the report would say nothing about the other 1,200 or so products, such as firewalls,
  printers, storage and cameras, and P3 would have nothing to build on.
- **Nmap's own HTTP scripts.** They need Nmap, and each would have to be reviewed for the script
  allow-list.

## 9. Not verified

- **Appliances.** No firewall, storage unit, printer, camera or hypervisor was tested, only programs that
  run in a container. The library has recognisers for Fortinet, Synology, QNAP, Proxmox, MikroTik, iDRAC and
  others; whether they work on real devices is not known.
- **Other versions.** Most rows were read from one version. Only Grafana, Portainer, Jellyfin,
  Vaultwarden and File Browser were read from the newest release too.
- **Fresh installs.** Most programs had just been started and never set up. A configured one can look
  different. Nextcloud was missed in both states.
- **Whether the CVE matches are right.** Eight were compared with NVD's version ranges and fit. The rest
  were only counted.
- **Side effects of the version paths.** They are GET requests that the programs' own pages use, but no
  state was compared before and after. The lab does that in P2.
- **HTTPS and Windows.** Every program answered over plain HTTP, and the prototype ran on Linux.

## 10. Questions for the owner

Answered on 2026-12-26: 1 to 5 as recommended. Question 6 is still open.

1. **Library in the repository, or downloaded with `db sync`?** Recommended: in the repository, at a fixed
   commit, updated by a pull request.
2. **All recognisers, or only products with a version row?** Recommended: all. A name without a version is
   still useful in the report, and P3 needs it.
3. **May Sussus send a product's version path once the product is recognised?** Recommended: yes. Without
   it only the versions on the start page are read: 8 of the 26 programs in section 4.
4. **A recognised product with exploited CVEs but no version:** a line in the Info finding, or a finding of
   its own with confidence `possible`? Recommended: a line. A finding per guess is what the Windows work
   had to undo.
5. **Programs behind a reverse proxy.** Checks ask the address, not the name, so a proxy shows its default
   page and the programs behind it stay hidden. Should `web-product` also ask by name, for host names listed
   in the scope? Recommended: yes, in P2. The address contacted stays the one that was scanned.
6. **Which programs and devices matter to you?** The table starts with what could be run in a container. Name the ones on
   your networks (router, storage, hypervisor, cameras), and they go first.

## 11. P1 as built

`web-product` sends `GET /`, follows at most three redirects on the same service, and fetches the icon the page
names and `/favicon.ico`, each moved at most once. That is eight requests at most and three as a rule. A path that
the web stage would refuse (`request_refusal`: logout, install, debug endpoints) is not followed, and neither is one
that the engagement excludes (since 2026-12-28). The result is
"no result", not "nothing found", when the connection fails or the service answers 429 or 5xx and nothing was
recognised, when the start page redirects to a page that was not read, or was cut off, and nothing names the program
(since 2026-12-28), and when more than three programs fit. What the page says counts for more than its icon.

**The 34 programs of section 1:** 33 named, no wrong name. Pi-hole stays unnamed, because it answers 403 on `/`.
AdGuard Home is named once it is set up; before that it sends `/` to its installer, which Sussus does not follow,
so the answer is "no result".
The recordings are in `tests/fixtures/plugins/web-product`.

**Programs it had not been tuned to.** 33 recognised out of 34 says little, because the rows were written for those
programs. So two more sets were chosen before anything was known about them, and the first answer was counted:

| | Third set, 15 | Fourth set, 10 |
|---|---|---|
| Right name | 7 | 5 |
| No name | 6 | 5 |
| Wrong name | 2 (Calibre-Web, Alertmanager) | 0 |
| Of the right ones, with a wrong one beside it | 0 | 1 (Pushgateway, also called Prometheus) |

So expect about half of the common programs to be named, and the rest to stay "http" until they get a row. The three
wrong names led to changes in the rules, and the fourth set ran after the first two of them. Programs from both sets
have rows now, so these numbers cannot be measured again on them.

**An adversarial review** then tried pages that only say a name: about 45 of them got one ("Xerxes" was Erxes, a
link to GitLab was GitLab, "Cambiar Clave" was Clave). The rules in section 3 about whole words, links, paths,
descriptions, vendors and shared icons come from it, and the pages are in the tests. The recorded programs keep
their names. The two blind sets were not run again after that, so the share of named programs can be a little lower.
Known and left: an article with the name in its title ("MLflow tutorial") is taken for the program.

**Processor time** for one service: 0.01 s as a rule, 0.1 s on the largest pages, and 0.9 s at most on pages
written to be slow, in steps of 0.04 s at most. Other hosts' checks get their turn in between.

**HTTPS** was tried once: Portainer on 9443 with a self-signed certificate, found by Nmap.

**Not verified:** real appliances (section 9 still holds), a scan from Windows, and what the recognisers for
programs nobody ran here do.

**Left for later:** a page that nobody recognises often says its name in the title ("Radarr", "Netdata"). Showing that
title for the unrecognised ones would cover much of the missing half. It is text chosen by the target, so it needs
its own decision.

## 12. P2 as built

**The version.** A row in `recognition/products.py` says where it is, tried in order: the pages already
fetched, then at most two fixed paths. Only the version leaves the reader (`recognition/version.py`). The
finding holds the path, the status and the version, and the store's table `components` (schema 7) holds the
same. Tests check that Sonarr's API key is in neither.

**By name.** The host is asked by address, then by each of its names listed in scope (at most ten), always
at the address that was scanned (`ctx.http(..., hostname=)`). A name that shows the same page as before,
byte for byte, costs one request. Any other name is refused before anything is sent.

**A service that stops answering** must not cost the program that was already found, nor the host its other
checks. No further name is asked for after two failures in a row, 60 requests or 30 seconds, and no version
path after one that got no answer. What was found is reported; the names that were not looked at make the
check a coverage gap (`NoResult` with observations). Since 2026-12-28 every request that got no answer does, the
one for the version too. The exception is an address without any answer, when a name shows a program.

**In the report** the table "Programs with known vulnerabilities" has one line per program. The last column is
the lowest later version that none of the matches is listed for. Sources often name only the last affected
version; then it says "> 13.0.1". On eight programs in versions from 2022 and 2023, the open list went from
672 findings to 53, with the rest folded under their program.

Two sites that show one program in two versions on the same port are two lines.

**In the diff** a match closes only when the newer scan read a version of the same product on that port, and,
where two sites show the program, the version of both. A gap elsewhere, such as a 503 by address, does not hold it
open then.

**Checked:**

- Two CVEs per program from NVD, frozen in `tests/fixtures/vulndb/products`, in the lab
  (`lab/compose.d/products.yml`, `.200`-`.205`): Grafana, Gitea, Vaultwarden and Nextcloud get the right version
  and matches, Gitea also behind a proxy that shows it by name only. When a twin hides its version path between
  two scans, its matches are "not re-tested". Run on a scratch copy of the lab in a cloud session, not yet in the
  lab job.
- **Side effects.** Before and after three scans of the four programs with all checks, one of them with Nmap,
  every table in their databases was the same, but for those where Grafana notes its own background jobs.
  Nextcloud fills its file cache at the first visit by anyone.
- **The newest release** of 33 programs on 2026-12-26, against what each says about itself
  (`docs/realworld-check.md`, "Programs"): 30 right, 3 without a version, none wrong. The first run found
  three rows that had gone stale: Traefik 3.8 and TeamCity 2026.3 were not recognised, and Sonarr 4 has moved
  its version.
- **A host listed by name only.** With nothing but `git.lab.test` in scope, a scan of the scratch lab found Gitea
  1.20.0 behind the proxy, and its matches. Tried once by hand; the refusals are in the tests.

**Limits:**

- **No version without a login:** Pi-hole 6. If any of the program's CVEs is in KEV, the finding says how many.
- **A flaw in a part of a program can be missed.** CVE-2023-49103 (KEV) is in ownCloud's app `graphapi`, which has its
  own version, and ownCloud does not show it. Pi-hole's core is read, because Pi-hole tells its version.
- **Vault 2.2.3 is "no result".** Its start page comes back empty to a client that does not take compressed
  answers, and Sussus asks for none.
- **A program under a path** (`/grafana/`) gets no version from a fixed path: the paths are only asked for at the
  root of the service.
- **A program that only answers to its own name** (ownCloud's trusted domains) gives no version by address. List
  the name in scope.
- **The library's own version readers are not used**, a change from section 5. Many take the first number that
  fits: the one for ActiveMQ reads the copyright year. A wrong version gives wrong CVEs. Six were gone through
  and became rows, though nobody ran the programs here: Bamboo, Bitbucket, Confluence, Jira, Cacti and
  MikroTik. So 43 programs have a version row, not the 95 or more that section 5 hoped for.
- **Not done:** Dolibarr, GLPI and Zabbix are recognised by name only, or not at all.
- **The excludes** of the engagement's web targets apply to the paths an answer chose: a redirect and the icon. The
  fixed paths in a program's row are held against the general deny list only.
- **Two sites of one program on a port.** A CVE that both versions match is one finding, and counts for one of
  them.
- **A scan by name over HTTPS** was only tried against a small test server, and none was run from Windows.

**Reviewed** by two agents that tried to break it. Nothing went to an address or a name out of scope. They
found, and the tests now cover: an expression that a page could make nine seconds slow; a version path that hangs
or resets costing the program, or the host's other checks; an error page's text taken for SonarQube's version;
a lowest clean version that a later branch, an incomparable range or another vendor name still covered; two
versions of a program on one port in one line; a hidden version counted as fixed when another site showed its
own; and a weekly check that passed when Pi-hole or n8n was not recognised at all.
