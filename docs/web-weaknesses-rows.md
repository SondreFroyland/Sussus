# The rows for the weakness checks (P3)

Status: **approved 2026-12-27**; P3a is being built. The design, and the questions for the owner, are in
[`web-weaknesses.md`](web-weaknesses.md). This file is for whoever builds the rows.

*Extra* is requests beyond what `web-product` sends. *As shipped* is a program just started from its container
image: *open* until someone changes a setting, *set-up* until someone finishes the set-up, *closed* unless someone
has opened it. "Not signed in" always means that Sussus sends no cookie and no login.

| Mark | Meaning |
|---|---|
| C | not compared before and after, or only in part: must be done before the row is written |
| K | its login covers every path, so a 401 on `/` closes the finding |
| L | asked also when another path of the program answered 401 |
| N | no safe answer exists or is known |
| P | reported as `probable`; all others as `confirmed` |
| S | the answer can hold a password, a key or private names: only the sign that fitted is kept, and `--record-dir` leaves it out |
| V | for some versions only; the notes below say how they are told apart |

## P3a: home programs (33)

| Program | Weak when | Weak answer | Safe answer | Extra | Severity | As shipped | Marks |
|---|---|---|---|---|---|---|---|
| Sonarr | no login | `/` 200 with the title `Sonarr` (3.x has no `window.Sonarr` there) | `/` redirects to `/login`, or 401 | 0 | Critical | open | S |
| Radarr | no login | `/` 200 with the title `Radarr`, and `window.Radarr` | the same | 0 | Critical | open | |
| Prowlarr | no login | `/` 200 with the title `Prowlarr`, and `window.Prowlarr` | the same | 0 | Critical | open | |
| SABnzbd | set-up not finished | `/` redirects to `/wizard` (4.0.3: `/sabnzbd/wizard/`; not followed) | `/` redirects to `/login` (4.0.3: `/sabnzbd/login/`), or is the program | 0 | High | set-up | |
| SABnzbd | no password | `/` is the program | `/` redirects to `/login` (4.0.3: `/sabnzbd/login/`) | 0 | High | open after set-up | S |
| qBittorrent | the scanner's network needs no login | `/` is the program (`id="desktop"`) | `/` is the login form (`id="loginform"`) | 0 | High | closed | S |
| Transmission | no password | `/transmission/web/` 200 | 401, or 403 with an address list | 0 | Critical | open (linuxserver) | |
| Jellyfin | set-up not finished | `/System/Info/Public`: `StartupWizardCompleted` false | the same field true | 0 | Critical | set-up | |
| Plex | belongs to no account | `/` 200 with `myPlexSigninState="none"` | `/` 401, or 200 with another `myPlexSigninState` | 0 | High | set-up | S |
| Plex | the scanner's network needs no login | `/` 200, `myPlexSigninState` not `none` | `/` 401 | 0 | High | closed | C P S |
| Home Assistant | no owner yet | `/api/onboarding`: step `user` not done | step `user` done, or 404 | 1 | Critical | set-up | |
| Home Assistant | the scanner's network needs no password | `/auth/providers` lists `trusted_networks` | the list without it | 1 | High | closed | C |
| Pi-hole 6 | no password | `/api/auth`: `session.valid` true | 401, `session.valid` false | 1 | Critical | closed | V |
| Pi-hole 5 | no password | `/admin/` 200 | redirect to `login.php` | 0 by name, 1 by address | Critical | closed | L V |
| AdGuard Home | no users, so no login | `/control/status` 200 with `protection_enabled` | 401 | 1 | Critical | closed | S |
| Syncthing | no password | `/meta.js`: `authenticated` true (1.23: `/` 200) | 403 (1.23: 401 on `/`) | 1 | Critical | open | K S V |
| File Browser | login switched off | `/`: `NoAuth` true | `NoAuth` false, and `AuthMethod` not `proxy` | 0 | Critical | closed | |
| Portainer | no administrator yet | `/api/users/admin/check` 404 with its message, and `/api/settings/public` without `RequiresSetupToken` true | 204 | 2 | Critical | before 2.43.0: open for 5 minutes after every start | |
| Portainer | set-up not finished, but locked, or a token is needed | `/api/users/admin/check` 303, or 404 with the token field true | 204 | 1 or 2 | Info | the rest of the time, until set up | C |
| Uptime Kuma 2 | set-up not started | `/` redirects to `/setup-database` | redirect to `/dashboard` (says nothing of an administrator) | 0 | Critical | set-up | C |
| Uptime Kuma | login switched off | HEAD `/metrics` 200, `text/plain` | 401 | 1 | Critical | closed | |
| Node-RED | no login | `/settings` 200 without the field `user`, or anonymous with permissions `*` | 401, or anonymous with permissions `read` | 0 | Critical | open | |
| Heimdall | administrator without a password | `/settings` 200 | redirect to `/login` | 1 | High | open | C |
| Vaultwarden | admin page without a token | `/admin` has `id="config-block"` | the token form, "admin panel is disabled", or 404 | 1 | Critical | closed | S |
| Nextcloud | set-up not finished | `/status.php`: `installed` false, and `/` loads `core-install.js` | `installed` true | 0 | Critical | set-up | |
| Calibre-Web | set-up not finished, default password likely in use | `/` redirects to `/admin/dbconfig` | `/` redirects to `/login`, or is the library | 0 | High | set-up | P |
| Dozzle | no login | `authProvider` `none` (4.x: `authorizationNeeded` false) | another provider, or true | 0 | High | open | S |
| Dozzle | the same, with a shell or actions | `none`, and `enableShell` or `enableActions` true | both false, or another provider | 0 | Critical | closed | S V |
| Grafana | anyone can read | not signed in, and `orgRole` `Viewer` | redirect to `/login`, or `orgRole` empty | 0 | Medium | closed | S |
| Grafana | anyone is administrator or editor | `orgRole` `Admin` or `Editor` | any other value of `orgRole`, or the redirect | 0 | Critical | closed | S |
| Traefik | dashboard and API can be read | `/api/version` 200 | 401 on `/api/version` | 0 | Medium | closed | |
| Traefik | anyone can add routes | `/api/http/routers` lists `rest@internal` | the list without it, or 401 | 1 | High | closed | C S |
| Ollama | reachable (it has no login) | `/api/version` 200 | none | 0 | High | open | N |

## P3b: development, operations and office programs (38)

| Program | Weak when | Weak answer | Safe answer | Extra | Severity | As shipped | Marks |
|---|---|---|---|---|---|---|---|
| Gitea | set-up not finished | `/`: `page-content install` and `name="db_passwd"` | the ordinary start page | 0 | Critical | set-up | S |
| Gitea | no user yet: the first to register is administrator | `/user/sign_up` has `name="retype"`, and `/api/v1/users/search?limit=1&page=100000` has `X-Total-Count: 0` | `/user/sign_up` without `name="retype"`, or a count of 1 or more | 2 | Critical | closed | P |
| Forgejo | set-up not finished | as Gitea | as Gitea | 0 | Critical | set-up | S |
| Forgejo | no user yet | as Gitea | as Gitea | 2 | Critical | closed | C P |
| Gogs | set-up not finished | `/` redirects to `/install`, with Gogs's cookie | `/` 200 with that cookie | 0 | Critical | set-up | |
| TeamCity | first start not finished, or no administrator | `/`: `FIRST_START_SCREEN`, or "no administrator account" | 401 "Authentication required" | 0 | Critical | set-up | |
| TeamCity | guest login on | `/login.html` links to `/guestLogin.html` (never asked for) | `/login.html` without the link | 1 | High | closed | L |
| n8n | no owner yet | `/rest/settings`: `showSetupOnFirstLoad` true | false, and no field `userManagement.enabled` | 0 | Critical | set-up | |
| n8n before 1.0 | user management switched off | `userManagement.enabled` false | none known | 0 | Critical | closed | C N V |
| Metabase | set-up not finished | `/`: `has-user-setup` false | true | 0 | Critical | set-up | S |
| Superset | visitors are administrators | the login page: role `Admin` (2.1.0: `common.menu_data.menu` has `Security`) | role `Public` only (2.1.0: that menu is empty) | 0 | Critical | closed | S |
| SonarQube | login not required | `/api/authentication/validate`: `valid` true | `valid` false | 1 | High | closed | |
| SonarQube | anyone can create projects | `/api/users/current`: not logged in, with global permissions | an empty list, or 401 | 1 | High | closed | |
| Nexus | anonymous reading | `/service/rest/internal/ui/user`: `anonymous`, and `/service/rest/v1/repositories` not empty | 401 or 403 on the first | 2 | Medium | open in 3.50, closed in 3.99 | C S |
| Jupyter | no token or password | `/api/status` 200 | 403 | 1 | Critical | closed | |
| Redis Insight | reachable (it has no login), with databases saved | `/api/databases` 200, a list that is not empty | none | 1 | Critical | closed | N S |
| Redis Insight | reachable, nothing saved in it | the same with an empty list | none | 1 (shared) | Medium | open | N |
| Netdata | no login | `/api/v1/info` 200 | 412 or 451 | 1 | Medium | open | C S |
| Alertmanager | no login: alarms can be silenced | `/api/v2/status` 200 | 401 | 1 | Medium | open | C K S |
| InfluxDB 1 | no login, or no administrator yet | `/query` without a query: 400 | 401 | 1 | Critical | open | V |
| InfluxDB 2 | set-up not finished | `/api/v2/setup`: `allowed` true | false | 1 | Critical | set-up | V |
| Vault | not initialised | `/v1/sys/health`: `initialized` false | true | 0 | Critical | set-up, with a configuration of its own | C |
| Vault | development mode | `/v1/sys/seal-status`: `storage_type` `inmem` | another storage | 1 | Medium | open | C P |
| ActiveMQ | console without a login | `/admin/index.jsp` 200 with the console's title | 401 | 1 | Critical | closed | L S |
| ActiveMQ | message API without a login (CVE-2024-32114) | `/api/` 200 | 401 | 1 | Critical | open in 6.0.0 to 6.1.1 | C L |
| Mailpit | no login | `/` 200 | 401 | 0 | Medium | open | K |
| Keycloak | no administrator, and strangers see the form | `/` has the form with `id="password"` | `/` redirects to `/admin/`, or says local access is required | 0 | Critical | closed | S |
| ownCloud | set-up not finished | `/` has `name="install"` | `/status.php`: `installed` true | 0 | Critical | installs itself | |
| phpMyAdmin | logs in to the database by itself | `/`: `logged_in` true | the login form | 0 | Critical | closed | S |
| pgAdmin 4 | desktop mode, no login | `/` redirects to `/browser/`, which answers 200 | redirect to `/login`, or `/` is the login page (8.1 with login by the web server) | 0 | Critical | closed | |
| Roundcube | installer left on: it shows the passwords | the login page has `id="login-addon"` with the warning | the login page without it | 0 | High | closed | P |
| FreshRSS | set-up not finished | `/i/`: title `Installation`, and no `auth_type` | `/i/` has `auth_type` | 0 | Critical | set-up | |
| FreshRSS | login switched off | `/i/`: `auth_type` `none` | `form` | 0 | High | closed | S |
| Cacti | set-up not finished, default password likely in use | `/` redirects to `/install/` (not followed) | title "Login to Cacti" | 0 | High | set-up | P |
| WordPress | set-up not finished | `/` redirects to `/wp-admin/setup-config.php` or `install.php` (not followed) | `/` 200 with WordPress's generator | 0 | Critical | set-up | |
| Drupal | set-up not finished | `/` redirects to `/core/install.php` (not followed) | a page with Drupal's generator | 0 | Critical | set-up | P |
| Joomla | set-up not finished | `/` redirects to `/installation/index.php` (not followed) | a page with Joomla's generator | 0 | High | set-up | P |
| GLPI | set-up not finished | a link to `install/install.php` | a form to `/front/login.php` | 0 | Critical | set-up | P |

Notes:

- **Order inside a program.** While a set-up row is weak, the program's other rows do not apply. The same holds
  where two rows are about one weakness: Grafana's "anyone can read" does not apply when `orgRole` is `Admin` or
  `Editor`, Dozzle's "no login" when its row for shell and actions is weak, and ActiveMQ's message API when the
  console is open.
- **n8n before 1.0** says that its set-up is done after someone chose to skip it, and is then open. Only those
  versions have the field `userManagement.enabled` (0.225.0 has it; 1.0.0 and 3.7.6 do not). With it,
  `showSetupOnFirstLoad` false means "cannot tell".
- **Pi-hole 6** does not give its version without the password. A Pi-hole whose version was not read is asked as
  version 6, and only an answer with the field `session` decides. The row for version 5 applies when a version 5 was
  read. How a version 5 answers `/api/auth` was not tried.
- **Syncthing 1.23** answers 401 on every path once it has a password, and is then no longer recognised: K holds for
  that version only. From 1.27 `/` is the same page with and without a password, and only `/meta.js` tells.
- **Dozzle 4** has `authorizationNeeded` instead of `authProvider`, and neither shell nor actions: that row does not
  apply.
- **Gitea and Forgejo without a user** are `probable`: the count is also 0 when every user is private.
- **File Browser behind a login proxy** (`AuthMethod` `proxy`) gives "cannot tell": whoever reaches the port past
  the proxy becomes administrator, and Sussus does not see whether that is possible.
- **Superset and Node-RED:** a `Public` role with some rights, and permissions `read`, are often meant that way.
  They belong to question 4 in the note.
- **InfluxDB 2** answers 401 on `/query`. The version decides which of the two paths is asked.
- **TeamCity** answers 401 on `/` when it is healthy, and its first start answers 503 or 401. The page is read
  whatever the status is.
- **Keycloak** shows the form only to a visitor it takes for local: on the host itself, or through a forwarder that
  does not add `X-Forwarded-For`. By address and by name can differ.
- **ActiveMQ** answers 200 on `/admin/` in 6.1.0 although its console asks for a login. Only `/admin/index.jsp`
  tells.
- **Titles and texts** were seen in English only. Where a page has a sign that is not text for people, the row uses
  that.
- **Not run yet, and needed before the row is written:** HEAD `/metrics` on an Uptime Kuma that asks for a login
  (GET gave 401), Keycloak 20 with an administrator, and whether Sussus still names a Plex that answers 401 on `/`.

## Recognition that must come first

- **When they ask for a login:** Sonarr, Radarr, Prowlarr (titles `Login - Sonarr` and so on, or a 401 whose realm
  is the program's name) and AdGuard Home 1.0.3.
- **Before they are set up:** WordPress, Drupal and Joomla. The redirect from `/` names them.
- **After they are set up:** WordPress and Joomla, by their generator tag, as `web-app-versions` reads it today.
  Without this the safe answer is never seen, and a finding never closes.
- **Pi-hole 5** answers 403 on `/` by address. If it cannot be named there, the row works by name only.
- **Ports** that are asked only when Nmap calls them HTTP: 9696 (Prowlarr), 19999 (Netdata) and 5540 (Redis
  Insight).
- **Redis Insight 2.42.0** has another title (`RedisInsight`).
- **Vault 2.2.3** sends an empty page to a client that does not take compressed answers.

## Cannot be told with a GET that Sussus may send

- **Default passwords:** Grafana, SonarQube, Calibre-Web, GLPI, Cacti, ActiveMQ, the images of ownCloud and
  RabbitMQ, Superset's Docker Compose set-up, and older qBittorrent.
- **Set-up:** AdGuard Home (the redirect does not name it), Gogs without a user, Nexus's wizard, Uptime Kuma without
  an administrator, Roundcube and Dolibarr that were never set up.
- **Other:** sign-up in Vaultwarden, a Jellyfin account without a password, a Dozzle that trusts a header from a
  login proxy, and Adminer, which lets a visitor name any database server by design.

Checks that exist already: Tomcat's Manager (`http-admin-panel`), Prometheus, Consul, etcd, CouchDB, Solr, Jenkins,
Kubernetes, Elasticsearch and the Docker API.
