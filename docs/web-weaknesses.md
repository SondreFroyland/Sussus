# Weak settings in recognised web programs (design note, P3)

Status: **approved by the owner on 2026-12-27**, with every recommendation in section 13. This is the note that
[`web-products.md`](web-products.md) asked for before phase P3. All of it is built: P3a (section 14), and P3b and P3c
(section 15). Sections 1 to 13 are the note as approved.

**One fault was fixed first** (2026-12-27). A web crawl (`web:` in the engagement, also at level `passive`) could
change data in some programs: it left an empty note in HedgeDoc (section 11).

Sussus now names the program behind a web port and reads its version. It does not say whether the program stands
open. This note proposes checks for that: a set-up that was never finished, a program without a login, a login that
was switched off. They run only on programs Sussus has recognised, with ordinary GET requests, and never try a
password.

*Run* means done in containers in a cloud session on 2026-12-26 and 27. *Read* means taken from documentation or
source code. A *row* is one weakness in one program, and becomes one check. *Weak* is the open state, *safe* the
closed one. *As shipped* is a program just started from its container image. The *deny list* is Sussus's list of
words in a path, such as `logout` and `install`, that it refuses to ask for.

## 1. Why

21 installations of 16 programs were started and scanned with today's Sussus, with the vulnerability database. 16 of
them were left as shipped.

| | Installations |
|---|---|
| Named by today's Sussus | 21 |
| Open to a stranger when the scan ran | 17, of which 13 as shipped |
| of the 17, called "most likely not vulnerable" in today's report | **15** (the other two have CVE matches) |
| of the 17, found by a throwaway prototype of this proposal | 17, and no false alarm on the other 4 |
| Extra requests the prototype sent | 9 in all |

The prototype was written for these 16 programs, and Sussus already knew all of them. So this shows that the answers
are there to read, not how often the checks will be right elsewhere.

**One example.** A new Sonarr asks for no login, and gives every visitor its API key, which other programs use to
control it. In the test, someone without an account used that key to set a new user name and password, and then
logged in. Sussus reports "Sonarr 4.0.20.3014 recognised", severity Info.

**How far it reaches.** 116 weaknesses in 58 programs were looked at, most of them on an old and a new release. 16
cannot be seen with a GET that Sussus may send. The other 100 can: 57 of them on a page `web-product` already
fetches, 37 with one more request and 6 with two. 96 of the 100 were run both weak and safe. Section 3 proposes the
ones worth having, as 71 checks.

## 2. What is added

**One small check per weakness and program**, for example `jellyfin-setup-unfinished`. Each has its own id,
severity, advice, and text in English and Norwegian. So you can accept one of them, or switch it off, without
touching the rest.

A check is a row of data, not code. It extends today's YAML checks (`docs/plugins.md`):

```yaml
id: jellyfin-setup-unfinished
program: Jellyfin                    # runs only where web-product recognised this program
ask: /System/Info/Public             # already fetched for the version, so no extra request
weak: [json, StartupWizardCompleted, false]
safe: [json, StartupWizardCompleted, true]
```

**A row says what weak looks like, and what safe looks like.** Silence is never taken for safe:

| The answer | Result |
|---|---|
| fits `weak` | a finding |
| fits `safe` | no finding, and an older finding is closed |
| fits neither, or both | "cannot tell": a gap in the report, with the reason |
| the row does not apply: another version, or another row already found the set-up open | nothing, and nothing is called safe |

This matters because pages mislead. All of these were seen:

- Grafana's page can say `"anonymousEnabled":true` while everyone is sent to the login page.
- Syncthing sends the same start page with and without a password.
- A new Portainer says "No administrator account found", but from 2.43.0 nobody can use that without a token from
  its log.
- The prototype first missed Node-RED: it searched the text for `"user"`, which stood elsewhere in the answer. So
  rows test a named JSON field, not only text.

Ollama and Redis Insight have no login at all, so they have no safe answer. For them, being reachable is the
finding. An n8n before 1.0 has none that can be trusted.

**How it runs.** These checks are a second round, after `web-product`. They get the program and the pages it
fetched, the first redirect included, so three checks that need one page cost one request. They run once for each
address or name the program was seen at. Today `web-product` skips a name whose start page equals an earlier one.
For these checks it must not: two Jellyfins show the same start page, and only one may be set up.

**Limits.** At most two extra requests for each program and name. A 401 or 403 is the answer for that path and stops
further requests, except where a row says that its path has a login of its own (ActiveMQ's `/admin/index.jsp` and
`/api/`, TeamCity's `/login.html`). `web-product`'s limit of 60 requests and 30 seconds for a service covers these
requests too.

## 3. What is checked

71 checks for 52 programs. This table has the home programs, which come first (section 9). The full list, with what
each check asks for, is in [`web-weaknesses-rows.md`](web-weaknesses-rows.md).

| Program | Weak when | Severity | As shipped |
|---|---|---|---|
| Sonarr, Radarr, Prowlarr (3 checks) | no login | Critical | open |
| SABnzbd | set-up not finished | High | until set up |
| SABnzbd | no password | High | open after set-up |
| qBittorrent | the scanner's network needs no login | High | closed |
| Transmission | no password | Critical | open (linuxserver's image) |
| Jellyfin | set-up not finished | Critical | until set up |
| Plex | belongs to no account | High | until set up |
| Plex | the scanner's network needs no login | High | closed |
| Home Assistant | no owner yet | Critical | until set up |
| Home Assistant | the scanner's network needs no password | High | closed |
| Pi-hole 5 and 6 (2 checks) | no password | Critical | closed |
| AdGuard Home | no users, so no login | Critical | closed |
| Syncthing | no password | Critical | open |
| File Browser | login switched off | Critical | closed |
| Portainer | no administrator yet | Critical | before 2.43.0: open for 5 minutes after every start |
| Portainer | set-up not finished, but locked or behind a token | Info | the rest of the time, until set up |
| Uptime Kuma 2 | set-up not started | Critical | until set up |
| Uptime Kuma | login switched off | Critical | closed |
| Node-RED | no login | Critical | open |
| Heimdall | administrator without a password | High | open |
| Vaultwarden | admin page without a token | Critical | closed |
| Nextcloud | set-up not finished | Critical | until set up |
| Calibre-Web | set-up not finished, default password likely in use | High | until set up |
| Dozzle | no login: all containers' logs can be read | High | open |
| Dozzle | the same, with a shell or actions switched on | Critical | closed |
| Grafana | anyone can read | Medium | closed |
| Grafana | anyone is administrator or editor | Critical | closed |
| Traefik | dashboard and API can be read | Medium | closed |
| Traefik | anyone can add routes | High | closed |
| Ollama | reachable (it has no login) | High | open |

*Open*: until someone changes a setting. *Until set up*: until someone finishes the set-up. *Closed*: weak only if
someone changed a setting. An older Portainer opens again at its next restart, and the text of the Info finding says
so.

After them come Gitea, Forgejo, Gogs, TeamCity, n8n, Metabase, Superset, SonarQube, Nexus, Jupyter, Redis Insight,
Netdata, Alertmanager, InfluxDB, Vault, ActiveMQ, Mailpit, Keycloak, ownCloud, phpMyAdmin, pgAdmin, Roundcube,
FreshRSS, Cacti, WordPress, Drupal, Joomla and GLPI.

**Severity follows what a stranger can do**, as in the checks that exist (`redis-no-auth`):

| A stranger can | Severity (CVSS score) |
|---|---|
| take the program over | Critical (9.4 or 9.8) |
| take it over, but only from the same network, or only if something else is also true | High (8.1 to 8.8) |
| read private content, or change a part of the program | High (7.3 to 8.6) |
| read or change a little | Medium (5.3 to 6.5) |

Heimdall, and FreshRSS with its login off, are High although a stranger becomes administrator: they control little
themselves. Heimdall also shows the API keys saved for the programs on it. SABnzbd is High because it refuses public
addresses as shipped. An open Grafana with the role Editor is Critical together with Admin, although an Editor only
changes a part of it: one setting gives both, and one check reports both.

**Confidence** is `confirmed` when the check saw the weak state itself, and `probable` when a part is assumed. For
Calibre-Web that is whether the default password still works.

**Every text says "open from where the scan ran".** Sonarr, SABnzbd, qBittorrent, Plex and Home Assistant can let
the local network in and ask others for a login.

**Default passwords** (such as admin/admin) cannot be seen without trying them, and Sussus does not. For the ten
programs that start with one, the `web-product` finding gets a line: "Sussus does not try passwords. Check that the
default one was changed."

## 4. What you will see the first time

Not measured on a real network. From the table above and the code as it is today:

- **A program with a login gives no finding.** The known exceptions are an n8n before 1.0 and a File Browser behind
  a login proxy: they always give "cannot tell".
- **A program Sussus does not recognise gets no check, and the report does not say so.** Expect about half of the
  common programs to be named (`web-products.md`, section 11). Of those, the 52 in section 3 get checks.
- **16 programs are open as shipped until someone changes a setting:** Sonarr, Radarr, Prowlarr, SABnzbd (also after
  its set-up is finished), Transmission, Syncthing, Node-RED, Heimdall, Dozzle, Ollama, Redis Insight, InfluxDB 1,
  Mailpit, Netdata, Alertmanager and Vault (its image starts in development mode). Expect one finding for each of
  them that you run without a login.
- **The mark for the host changes.** One Critical or High finding makes it "most likely vulnerable". One "cannot
  tell" makes it at least "somewhat vulnerable".
- **Open on purpose?** `sussus triage accept` takes the finding out of the list. The mark for the host stays, as for
  every accepted risk today. You can set the mark yourself with `sussus verdict`, for one scan at a time.
- **The first `diff` says "new"** for weaknesses that were there all along, as for any new check. A scheduled scan
  sends a notice about them.
- **A few more requests:** at most two for each program and name. The engine keeps this limit whatever the rows ask. A name that shows the same start page as an
  earlier one costs one request today. There the version is asked for again too, so up to four more.

## 5. Why Nuclei's checks are not used

Nuclei is the open scanner that Sussus's list of recognisable programs comes from. P3 was meant to use its checks
too. They were tried, and are used only as a list of ideas.

- **Many break our rules.** Of 158 that send only plain GET requests, 44 do, most of them by fetching secrets or
  personal data. One downloads the private key to a Kubernetes database. The deny list stopped none of the 44, and a
  stricter automatic filter still let 8 through.
- **Many are out of date.** 22 were run against a program in the weak state they look for. 9 found nothing. Two
  others gave an alarm also when a password was set.
- **They never say "safe".** No match can mean safe, or not understood.

So every row is written by hand. 39 of the 158 gave ideas for programs we already know. The rest came from the
programs' own documentation.

## 6. A GET can change something

Trying things out showed that "only GET" is not enough:

| Request | What it did |
|---|---|
| Jellyfin, `GET /Startup/User` | made an administrator without a password |
| HedgeDoc, `GET /new` | made a new note |
| FreshRSS, `GET /i/?step=5` during set-up | broke the installation for good |
| ActiveMQ, `GET /api/message/...` | took a message off the queue |
| Home Assistant, `GET /api/` five times | got the scanner's address banned, where a limit was set |
| TeamCity, `GET /guestLogin.html?guest=1` | logged in as guest |

The deny list lets all of them through. So a path is accepted in a row only after three questions:

1. **Does it change anything?** Files and database tables are compared before and after ten requests. This is done
   for most rows. The full list marks those that remain, and they are done before the row is written. The ordinary
   traces of a visit are accepted: a log line, a session.
2. **Does it count against anyone?** A failed login, a warning to the owner, someone logged out.
3. **What does the answer hold?** A path that gives less is preferred. `GET /query` without a query shows whether
   InfluxDB asks for a login, and names no database.

**Five small effects are known.** When qBittorrent lets the scanner in without a login, every request makes a
session, and after about 20 an administrator who is logged in is logged out. Syncthing keeps 25 tokens, and every
new visitor uses one. Transmission can lock everyone out after 100 failed logins, and counts a visit without the
password as one; later versions have this off until it is chosen, 3.00 always has it on (read in its source). An open
Grafana writes one row for each new anonymous visitor. An open Plex adds the scan to its traffic statistics. An
ordinary scan already sends requests like these. P3 adds none for qBittorrent, Transmission and Grafana, and one for
Syncthing.

**Some answers hold secrets.** 25 of the 71 checks read an answer that can hold a password, a key or private names.
For 16 of them it is a page Sussus fetches already. 9 ask for something new, because no lighter path was found:
AdGuard Home, Syncthing, Vaultwarden, Traefik's routes, Nexus, Redis Insight, Netdata, Alertmanager and ActiveMQ's
console. Vaultwarden's open admin page holds the password of its mail server. Gitea's installer shows the database
password. Sussus must read such an answer to see that it is open. It stores the path, the status and which sign
fitted, never the answer. The full list marks these rows. Tests plant secrets in the answers, and look for them in
the store, the report and the audit log. This is question 6.

`--record-dir` was an exception: it saves whole answers for making tests, in files that others on the machine could
read. P3 makes the files private, says so when it is used, and leaves out the answers of the marked rows, also where
`web-product` or another check fetched them. A separate switch keeps them, for our own lab.

## 7. Report, triage and diff

**The report's table of programs** lists only those with known vulnerabilities today. It will list every recognised
program, with a new column **Access**. It shows the first of these that fits: open without a login / set-up not
finished / cannot tell / nothing open found / not checked. "Nothing open found" does not promise that there is a
login.

**The list of checks** in the report would grow from 57 to 128. The new ones are listed only for programs that were
found.

**The store gets one new table** (schema 8): for each scan, host, port and name asked, the program, the status of
its start page, and what each check answered. Today's records are kept per port. With two programs behind one port,
a safe answer from one would close the finding on the other. For the same reason the name asked becomes part of the
finding's id.

**A finding closes** when the same check gave the safe answer at the same name, or when the port is closed, as
today. Silence closes nothing: a program that is no longer recognised is "not re-tested". Ollama and Redis Insight
have no safe answer, so their finding closes only when the scanner can no longer reach the port.

**One new rule in `diff`.** When you turn on a login in Alertmanager, Mailpit or Syncthing 1.23, every page answers
401. Sussus then no longer recognises the program, and the finding would stay "not re-tested" for ever. For these
three only, a 401 on the start page at the same port and name closes it, when its words are the ones that program
uses. Any other 401 proves nothing: a proxy can guard the pages and leave the API open. Traefik with a login is no longer recognised either.
Its finding stays "not re-tested", and the report says that the start page no longer shows the program.

## 8. The rules in ARCHITECTURE section 2

No rule needs an exception. The checks use the same client, address and name as `web-product`, so scope, rate limits
and audit log are as today. They ask for fixed paths with GET or HEAD. They send no password, take no step in a
set-up, and use no flaw. One row, ActiveMQ's `/api/` (CVE-2024-32114), shows a known flaw by asking for a page that
should want a login.

Rule 3 also says "no data extraction". Some answers hold secrets (section 6), and whether that is acceptable is
question 6.

## 9. Phases

| Phase | Content | Done when |
|---|---|---|
| Before P3 | The fault in the web crawl (section 11) | A crawl of HedgeDoc leaves no empty note |
| P3a | The missed versions and CVE names (section 11, point 3), the machinery, the store and report, the diff rule, and the 33 checks for home programs | Every check has a recording of the weak state, and of the safe state where one exists. The lab finds four weak programs and nothing on four closed ones. A login turned on between two scans closes the finding |
| P3b | The other 38 checks | The same recordings |
| P3c | What question 4 decides | The same recordings |

A *recording* is a saved answer from the real program, used in the tests. Where an answer can hold secrets, it is
made in our own lab with planted values, and read through before it is committed.

- **Lab.** New hosts: an open Grafana, a Nextcloud that was never set up, a Node-RED and a Syncthing 1.23 without a
  login. The last two get a login between two scans: Node-RED closes by its safe answer, Syncthing by the new rule.
  P2's Grafana, Vaultwarden and Nextcloud are closed and must give no finding, and a File Browser with its login on
  joins them. P2's Gitea has no user and open registration, which is one of the weaknesses in P3b. It gets a user
  first.
- **Recognition first.** Sussus does not yet recognise some programs in the state a check needs. Examples are
  Sonarr, Radarr and Prowlarr when they ask for a login, WordPress, Drupal and Joomla before they are set up, and
  Pi-hole 5 when it is asked by address. Each phase starts with its own. The rows file has the list.
- **Keeping the rows true.** The weekly job starts the newest image of 33 programs already. 17 of the 71 rows are
  weak there as it starts them, so their weak answer is tested with little extra work. The job gets the missing home
  programs in P3a. The rest are kept true by recordings only.
- **Profiles.** Choosing one of these checks also runs `web-product`, which it depends on. A profile that excludes
  `web-product` but keeps these checks is refused with a message.

## 10. Considered and left out

- **Tests for known flaws.** 26 of the 63 programs Sussus has its own rows for have flaws in CISA's list of
  exploited ones, 111 in all. By our own reading 65 of them need no login, and only 2 of those can be shown without
  using the flaw. The version stays the way to find them.
- **Trying default passwords.** Against the rules.
- **One check for all programs.** It would be less work to keep, but would have one text and one severity for
  everything.
- **AdGuard Home's unfinished set-up.** Its start page only redirects to `/install.html`, which does not name the
  program. Asking for more would be trying paths to see what is there, which `web-product` never does.
- **Superset's published secret key.** The cookie every visitor gets shows whether the server uses one of a few
  published keys. Nothing is sent, but it is close to trying a password.
- **Weaknesses that say little on their own,** such as Jellyfin's list of user names and Tomcat's examples.

## 11. Found on the way

1. **The web crawl can change things, and may log in.** At level `passive` it followed HedgeDoc's `/new` link, which
   left an empty note. It also opened four help pages, which HedgeDoc copies into its database the first time anyone
   opens them (run). TeamCity's login page has a link of the same kind, which logs the visitor in as guest if that
   is on. A crawl that starts at that page would follow it (not run). This breaks our own rule. **Fixed
   2026-12-27**, before P3 ([`web-app-testing.md`](web-app-testing.md), section 3.3).
2. **`web-product` opens SABnzbd's set-up page**, because the start page redirects there. On Windows that page sets
   the program's language from the installer (read). P3a reads the redirect without following it. The cost: the
   version stands on that page, so an SABnzbd that is not set up is named without a version, and gets no CVE matches
   until it is set up.
3. **Some versions and CVEs are missed.** The newest n8n, RabbitMQ and Alertmanager show their version, and Sussus
   does not read it. NVD lists some products under two names, and Sussus looks up one. Three exploited CVEs are
   missed that way. This is done first in P3a.
4. **Metabase got five false CVE matches** in its newest version, two of them critical. Fixed together with this
   note.

## 12. Not verified

- Nothing was run behind a login proxy, over HTTPS, under a path such as `/sonarr/`, on Windows or on a real device.
  No router, NAS, camera or printer was tried.
- Whether Sussus names the program in the state a check needs was scanned for only a part of them. The rest were
  compared with the recognisers offline.
- Nobody finished the installer as a stranger for Drupal, Joomla, GLPI, Cacti, or WordPress without a configuration.
  That it gives an administrator is read or assumed. What an administrator can do afterwards was mostly not run.
- Not run: Dozzle's shell and actions, Grafana with the role Editor, Plex with a real account, and HEAD `/metrics`
  on an Uptime Kuma that asks for a login. Vault in development mode is reported, but it was not shown that a
  stranger gets in.
- Plex without an account and n8n before 1.0 were run in the weak state only.
- Only files and tables were compared before and after, not memory.
- The changes to the store, the diff and the second round are not built. The review tried today's code with
  hand-made scans.
- Pages were seen in English only.
- Severities are proposals.

## 13. Questions for the owner

If you agree with every recommendation, the fault in section 11 is fixed first, and then P3a, P3b and P3c are built
in that order.

1. **One check for each weakness, written by us?** Recommended: yes. Each then has its own text and severity, and
   can be accepted or switched off alone. The cost is 71 more checks, and up to 20 more from question 4, with text
   in two languages. A row can also go stale when a program changes. This is the hardest answer to change later:
   triage and `diff` remember the check's id.
2. **Which programs and devices do you have?** This is question 6 in `web-products.md`, still open. Answer in the
   chat, not in a file: this repository is public. Without an answer the home programs in section 3 come first.
3. **Should the checks run by default?** Recommended: yes, as part of the `web` checks. If they have to be asked
   for, an open program stays "most likely not vulnerable" until you remember to. The profile `infrastructure`
   leaves out the `web` checks today, and would leave out these too.
4. **What about open registration, and pages that are public on purpose?** 20 weaknesses in 16 programs: anyone can
   make an account in Gitea, read a Calibre-Web library, or write a guest note in HedgeDoc. Recommended: Info, since
   it is often meant that way. But High for TeamCity, where a new account could read and start builds in every
   project, and for File Browser, where a new account could list the owner's files. The alternative is Medium for
   all of them, which makes every such host "somewhat vulnerable".
5. **Is an unfinished set-up Critical, although the program is usually still empty?** Recommended: yes. The first
   visitor becomes administrator of a program on your machine, and the way out is quick: finish it or remove it. The
   text says that a new program holds nothing yet, and that one in use can end up here if it loses its
   configuration. The alternative is High. The mark for the host is the same.
6. **May a check read an answer that can hold a secret, when it keeps nothing of it?** This is about rule 3, "no
   data extraction". Recommended: yes. The answer is read in memory, one sign is looked for, and the rest is dropped
   (section 6). Nuclei's checks were turned down because many of them fetch the secret itself. The alternative is to
   leave out the 9 checks that ask for something new. An open Vaultwarden admin page would then not be found.

## 14. P3a as built

**33 checks for 24 programs**, all in section 3's table. They are YAML files in
`src/sussus/plugins_builtin/programs/`; how to write one is in [`plugins.md`](plugins.md), "Checks of one recognised
web program". What each asks for, and what was found while recording it, is in
[`web-weaknesses-rows.md`](web-weaknesses-rows.md).

**Different from the plan:**

- **Ids.** A finding's id holds the name asked, as planned. Names that show the same start page share one finding, so
  one open program with three names is reported once. The id holds the first of all those names, also when only some
  of them are open. The finding lists the names that are.
- **Closing a finding of several names** takes a safe answer at every one of them.
- **Accepting it holds for the names it has then.** Two servers of one program show the same page and share a finding.
  When the second one opens, the finding is open again and `diff` calls it new.
- **Not asked is a gap.** A check that sends nothing because the program refused an earlier path says "cannot tell".
  It said nothing before.
- **Access** in the report has a dash when a program is known from a version match only.
- **Known vulnerabilities** in the same table has a dash when nothing was looked up. It said 0 before.
- **`--record-dir`** makes its files readable by the user only and leaves out the marked answers;
  `--record-secrets` keeps them.
- **The weekly job** went from 33 to 43 programs, and 16 of them are weak as it starts them.

**How the rows were made.** Each program was started in containers, as a rule in the newest version and one or more
older ones, in every state its rows tell apart. Each state was scanned, and the answers saved as recordings
(`tests/fixtures/programs/`, 208 of them). A test replays them all, and wants a weak and a safe one for every row
that has a safe answer. Keys, tokens and cookies are taken out of them.

**The first drafts were wrong in ways that only running showed.** The conditions of 27 rows were changed. The worst:

| Program | The draft said | In fact |
|---|---|---|
| Pi-hole 4 and 5 with a password | open | before 2023 the dashboard opens with a password too, with a few numbers and a link to log in |
| Dozzle 5.2 to 5.8 with a user name and a password | open | the page still says that no provider is set |
| Heimdall, another user than the administrator | open or closed, after that user | nothing can be told about the administrator |
| Uptime Kuma up to 1.12, login off | closed | `/metrics` asks for a login anyway |
| Traefik, the owner's own open route to its REST provider | closed | open: the row now asks for another path, and says "cannot tell" |
| Vaultwarden behind a proxy that answers 404 on `/admin` | closed | nothing can be told |
| Plex without an account, asked from another network | closed | it refuses other networks, account or not |
| Uptime Kuma with a login, behind a Traefik that shows its own `/metrics` | open | the proxy's numbers were taken for Uptime Kuma's: now "cannot tell" |
| Pi-hole 6 without a password, asked by a name that is not its own | closed | open: the refusal itself says that no password is set |
| Home Assistant up to 2023.11 with trusted networks, asked from another network | open | closed: it lists them to everyone, so an older list now gives "cannot tell" |
| Calibre-Web up to 0.6.12 that was never set up | closed | open: its set-up page had another path |
| Transmission without a password, behind a proxy | cannot tell | open: the `Server` header is the proxy's, so the row looks at the page and the redirect too |

**Reviewed.** Seven reviewers tried to break it: the engine, the store and the diff, what is kept of an answer, the
lab, and the rows behind proxies, by their conditions and by their texts. Everything they reproduced was fixed, or is
listed under "Limits". The worst:

- A finding with several names could be closed by a safe answer at one of them, and got a new id when the first name
  was closed.
- The check `http-security-headers` kept the session cookies of open programs in its evidence. It now lists the
  names of the headers, and values only of those it asks about.
- `--record-dir` kept a program's keys when another check than its own had fetched the page, or when the scan
  stopped before the program was known.
- The advice left a stranger's way in: a key, a user or an administrator token that a visitor had made or read still
  worked after the login was on (Syncthing, Vaultwarden, qBittorrent, Grafana, Pi-hole 6, File Browser). It also
  locked the owner out of File Browser. The texts now say what to replace or remove.
- Accepting one open server of a program hid a second one that opened later.
- Behind a proxy that ends HTTPS, a Sonarr with a login was not recognised, so its finding could never close.
- The weekly job said "ok" for a program whose closed state its check no longer understood.

**What a scan leaves behind.** Before and after ten rounds of requests, the files and tables of the programs marked C
were the same, but for these: Heimdall makes a session file for each request, and logs it. A Nextcloud or an ownCloud
that was never installed but has a complete `config/autoconfig.php` installs itself at the first visit by anyone, a scan
included. A Cacti 1.2 whose login method is still `None`, which 1.2 no longer has, turns its login on at the first visit
and empties the administrator's password (read, not run). A scan adds about 9 KB to the traffic statistics of a Plex
whose network needs no login.

**Limits:**

- **"Nothing open found" is not "closed for all".** Uptime Kuma without an administrator, once its database is chosen,
  and on every new version 1; a Node-RED whose `default` user may write but not read; a Traefik whose REST provider
  is open while its API asks for a login: all three stand open, and no GET shows it.
- **Two findings for one program.** Asked by address and by name, a program can show two different start pages
  (Pi-hole, Nextcloud). It then gives one finding for each, and each is accepted on its own.
- **Names whose servers hang** cost up to ten seconds each. After two of them in a row the names that are left are not
  looked at, and the report lists them as a gap.
- **Not named, so not checked:** AdGuard Home before its set-up; Pi-hole 5 in containers from 2023 when asked by
  address (list `pi.hole` in scope); Traefik, Dozzle and Grafana under a path or with a login in front; Uptime Kuma
  and others behind a login proxy.
- **Two versions that could be read and are not:** AdGuard Home and Pi-hole 6 without a password give theirs on a path
  behind the login.
- **"Cannot tell"** is also the answer for an Uptime Kuma 1.13 to 1.16 with its login on, for the beta of Uptime
  Kuma 3 unless its Prometheus API is on (read, not run), for a Home Assistant before 2024.2 that has trusted
  networks, for a Grafana that gives visitors the role None, and for a server asked by a name it does not know
  (SABnzbd).

**Not verified:** HTTPS, a real device, a scan from Windows, and most programs by name (the lab and the recordings ask by
address). Plex with a real account: an account was only imitated. Dozzle's shell and actions were seen as switched on,
and not used. Portainer ran without the Docker socket. Versions between those that were run.

## 15. P3b and P3c as built (2026-12-28)

**60 more checks**: 40 weaknesses in 29 development, operations and office programs, and 20 where anyone may make an
account or read something that can be public on purpose. That makes 93 checks for 54 programs. The rows are in
[`web-weaknesses-rows.md`](web-weaknesses-rows.md), and were made in the same way as those of P3a: 654 recordings now,
446 more than before.

**Different from the plan:**

- **Joomla's unfinished set-up is Critical**, not High. Its container images switch off the proof of access that
  Joomla otherwise asks for, and nothing shows a scan which of the two it is.
- **The limit of two more pages** for each program and name was a property of the rows. It is now kept by the engine:
  a third page is not asked for, and the check says "cannot tell".
- **A check does not ask for a page that cannot change its answer.** Cacti in a folder was asked for a page at the root
  as well.
- **FreshRSS and Calibre-Web** (P3a and P3b) said "cannot tell" when anyone may read them. The rows of P3c say that part
  now, so the login and the set-up are called what they are.
- **OpenBao has the two rows of Vault.** The plan had none for it. OpenBao 2.0 and 2.1 were called Vault and got them
  that way, and would have lost them when they got their right name.
- **Sussus reads up to 1 MB of a page** instead of 128 KB, and keeps the first 128 KB and the last 32 KB of it. Superset
  writes a language file into its page before the part that tells who the visitor is.

**The first drafts were wrong here too.** The worst:

| Program | The draft said | In fact |
|---|---|---|
| Gitea and Forgejo with the form for new accounts closed | closed | open: registration with an OpenID has a setting of its own, which older installers turned on, and a stranger made an account that way |
| Gitea with no user, where GitHub logs people in | closed | the first of them becomes administrator: now "cannot tell" |
| n8n in preview mode, without an owner | closed | open: it says that its set-up is done all the same |
| Vault in development mode with a folder as its storage | closed | nothing can be told: it looks like any small Vault |
| pgAdmin behind a proxy that names one user for everyone | closed | whoever sends that header is logged in: now "cannot tell" |
| Alertmanager and Mailpit when a proxy guards only the API | closed or open | their own login covers every page, so no answer of theirs says closed |
| WordPress with a login in front of `/wp-admin/` | open | closed: the installer cannot be reached |
| SonarQube as shipped | not asked | closed: the pages were asked for in the wrong order |
| File Browser behind a login proxy, with registration on | open | an account made there cannot log in |
| Superset with LDAP and registration on | open | closed: there is no form |
| FreshRSS where anyone may read, with registration on | cannot tell | open: that page has no link to the form, so the form is asked for |

**Reviewed (2026-12-28).** Three reviewers went through the rows, their texts and the engine, and one more checked each
of their 36 findings, nearly all by running the program. Each led to a change, or to a limit named in the rows file. The
states they found are recordings now. Those that mattered most:

- FreshRSS whose web server or proxy names one user for everyone was called closed, while every visitor was
  administrator.
- phpMyAdmin with several servers was called closed when only the first one asked for a login.
- A Gitea before 1.14 that was never set up was called safe.
- A 401 from a proxy on the start page closed the finding of Alertmanager, Mailpit and Syncthing, also when the API was
  still open.
- WordPress behind a proxy that sends visitors of `/wp-admin/` to its own login, or answers 404, was called open.
- Superset 3 and 4 always gave "cannot tell", and no version.
- Advice left a stranger's way in after it was followed: InfluxDB 1's administrator, FreshRSS's user, Alertmanager's
  silences. For ActiveMQ it named a version with a hole that is being used.
- The page of an ownCloud can show two passwords, and `--record-dir` kept them.

One thing stays as approved: a role for visitors in Superset that may write is still Info, as every page that can be
public on purpose. The check cannot tell how much a right allows, and its text says so now.

**Limits** are in the rows file, under each part. The ones that matter most: a program in a sub folder is asked at the
root only; TeamCity that was left halfway through its first start, Keycloak before 26.1 and a Vault without its web
page say nothing or "cannot tell"; and registration through another login service is "cannot tell", because that
service decides who gets in.

**Not verified:** HTTPS, a real device, and most programs by name. The settings were changed in files and databases, not
by clicking through the menus that the advice names; the names of the menus were read in the programs' source.

