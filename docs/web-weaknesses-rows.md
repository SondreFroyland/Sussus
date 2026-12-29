# The rows for the weakness checks (P3)

Status: **approved 2026-12-27**, and all three parts are built. The tables say what the checks do now; the exact conditions are
in `src/sussus/plugins_builtin/programs/`. The design, and the questions for the owner, are
in [`web-weaknesses.md`](web-weaknesses.md).

*Extra* is requests beyond what `web-product` sends. *As shipped* is a program just started from its container
image: *open* until someone changes a setting, *set-up* until someone finishes the set-up, *closed* unless someone
has opened it. "Not signed in" always means that Sussus sends no cookie and no login.

| Mark | Meaning |
|---|---|
| K | its login covers every path, so the program's own 401 on `/` closes the finding (not that of a proxy) |
| L | asked also when another path of the program answered 401 |
| N | no safe answer exists or is known |
| P | reported as `probable`; all others as `confirmed` |
| S | the answer can hold a password, a key or private names: only the sign that fitted is kept, and `--record-dir` leaves it out |
| V | for some versions only; the notes below say how they are told apart |

## P3a: home programs (33)

| Program | Weak when | Weak answer | Safe answer | Extra | Severity | As shipped | Marks |
|---|---|---|---|---|---|---|---|
| Sonarr | no login | `/` 200 with the title `Sonarr`, and `window.Sonarr` or `/initialize.js` | `/` redirects to `/login`, or 401 | 0 | Critical | open | |
| Radarr | no login | the same with `Radarr` | the same | 0 | Critical | open | |
| Prowlarr | no login | the same with `Prowlarr` | the same | 0 | Critical | open | |
| SABnzbd | set-up not finished | `/` redirects to `/wizard` (4.0.3: `/sabnzbd/wizard/`; not followed) | `/` redirects to `/login`, or is the program | 0 | High | set-up | S |
| SABnzbd | asks for no password | `/` is the program | `/` redirects to `/login` | 0 | High | open after set-up | S |
| qBittorrent | the scanner's network needs no login | `/` is the program (`id="desktop"`) | `/` is the login form (`id="loginform"`) | 0 | High | closed | S |
| Transmission | no password | `/` redirects to `/web/`, or that page is Transmission's | 401 with its realm, or 403 with an address list | 0 | Critical | open (linuxserver) | |
| Jellyfin | set-up not finished | `/System/Info/Public`: `StartupWizardCompleted` false | the same field true | 0 | Critical | set-up | |
| Plex | belongs to no account | `/` 200 with `myPlexSigninState="none"` | `/identity`: `claimed="1"` | 1 | High | set-up | S |
| Plex | the scanner's network needs no login | `/` 200, `myPlexSigninState` not `none` | `/` 401 | 0 | High | closed | C P S |
| Home Assistant | no owner yet | `/api/onboarding`: step `user` not done | step `user` done, or 404 | 1 | Critical | set-up | |
| Home Assistant | the scanner's network needs no password | `/auth/providers` lists `trusted_networks` under `providers` (from 2024.2) | the list without it, in any version | 1 | High | closed | |
| Pi-hole 6 | no password | `/api/auth`: `session.valid` true, or "no password set" | 401, `session.valid` false, and not that text | 1 | Critical | closed | L V |
| Pi-hole 5 or older | no password | `/admin/` 200 with the link to its settings | redirect to `login.php`, or 200 with the link to log in | 0 by name, 1 by address | Critical | closed | L V |
| AdGuard Home | no users, so no login | `/control/status` 200 with `protection_enabled` | 401 or 403, and `/` redirects to `/login.html` | 1 | Critical | closed | S |
| Syncthing | no password | `/meta.js`: `authenticated` true, or in versions without that field the device's id | 403 with `Forbidden`, 401 with `Not Authorized` | 1 | Critical | open | K S V |
| File Browser | login switched off | `/`: `NoAuth` true | `NoAuth` false, `LoginPage` true, and `AuthMethod` not `proxy` | 0 | Critical | closed | |
| Portainer | no administrator yet | `/api/users/admin/check` 404 with its message, and `/api/settings/public` without `RequiresSetupToken` true | 204 | 2 | Critical | before 2.43.0: open for 5 minutes after every start | |
| Portainer | set-up not finished, but locked, or a token is needed | `/api/users/admin/check` 303, or 404 with the token field true | 204, or open (the row above) | 1 or 2 | Info | the rest of the time, until set up | |
| Uptime Kuma 2 | set-up not started | `/` redirects to `/setup-database` | redirect to `/dashboard` (says nothing of an administrator), or a status page | 0 | Critical | set-up | |
| Uptime Kuma | login switched off | HEAD `/metrics` 200, `text/plain; version=0.0.4`, with `X-Frame-Options` | 401 with `WWW-Authenticate: Basic`, and a start page from 1.17 or later | 1 | Critical | closed | |
| Node-RED | no login | `/settings` 200 without the field `user`, or anonymous with a permission to write (`*`, `write`, `flows.write`, `nodes.write`) | 401 with `Bearer realm="Users"`, or anonymous with permissions `read` | 0 | Critical | open | |
| Heimdall | administrator without a password | `/settings` 200 with the link to Users, which only the administrator's page has | redirect to `/login`, and that link on the start page or the login page | 1 | High | open | |
| Vaultwarden | admin page without a token | `/admin` has `id="config-block"` | the token form, or "The admin panel is disabled, please configure ..." | 1 | Critical | closed | S |
| Nextcloud | set-up not finished | `/status.php`: `installed` false, and `/` loads the installer's script | `installed` true, or 400 with code 15 (asked by a name it does not know) | 0 | Critical | set-up | S |
| Calibre-Web | set-up looks unfinished, default password likely in use | `/` redirects to `/admin/dbconfig` (before 0.6.13: `/basicconfig`), and the page has no guest and no link to register | `/` redirects to `/login`, or is the library | 0 | High | set-up | P |
| Dozzle | no login | `authProvider` `none` (5.0, 5.1 and 4: `authorizationNeeded` false) | another provider, `authorizationNeeded` true, or the redirect to its login page | 0 | High | open | S |
| Dozzle | the same, with a shell or actions | no login, and `enableActions`, or `enableShell` where the shell is not refused, true | neither on, or a login | 0 | Critical | closed | S |
| Grafana | anyone can read | `orgRole` `Viewer` | redirect to `/login`, or `orgRole` empty | 0 | Medium | closed | S |
| Grafana | anyone is administrator or editor | `orgRole` `Admin` or `Editor` | `Viewer`, `None` or empty, or the redirect | 0 | Critical | closed | S |
| Traefik | dashboard and API can be read | `/api/version` 200 | 401 or 403 on `/api/version` | 0 | Medium | closed | |
| Traefik, from 2.1 | anyone can add routes | `/api/http/services/rest@internal`: `usedBy` has `rest@internal` | 404 "service not found", or nothing in `usedBy` | 1 | High | closed | S V |
| Ollama | reachable (it has no login) | `/api/version` and HEAD `/api/tags` 200 | none | 1 | High | open | N |

## P3b: development, operations and office programs (40)

| Program | Weak when | Weak answer | Safe answer | Extra | Severity | As shipped | Marks |
|---|---|---|---|---|---|---|---|
| Gitea | set-up not finished | `/`: `page-content install` and `name="db_passwd"`; before 1.14 `/user/sign_up` redirects to `/install` | the ordinary start page, and Gitea's own page at `/user/sign_up` | 1 (shared) | Critical | set-up | S |
| Gitea | no user yet: the first to register is administrator | `/user/sign_up` has `name="retype"`, and `/api/v1/users/search?limit=1&page=100000` has `X-Total-Count: 0` | registration is closed (`/user/sign_up` without `name="retype"` and without a link to `/user/oauth2/`, and 403 or 404 on `/user/openid/register`), or a count of 1 or more | 2 | Critical | set-up, when `INSTALL_LOCK` skips the installer | P S |
| Forgejo | set-up not finished | as Gitea | as Gitea | 0 | Critical | set-up | S |
| Forgejo | no user yet | as Gitea | as Gitea | 2 | Critical | as Gitea | P S |
| Gogs | set-up not finished | `/` redirects to `/install`, with Gogs's cookie | `/` 200 with that cookie | 0 | Critical | set-up | |
| TeamCity | first start not finished, or no administrator | `/`: `FIRST_START_SCREEN`, or "no administrator account" | 401 "Authentication required" | 0 | Critical | set-up | |
| TeamCity | guest login on | `/login.html` links to `/guestLogin.html` (never asked for) | `/login.html` without the link | 1 | High | closed | L |
| n8n | no owner yet | `/rest/settings`: `showSetupOnFirstLoad` true | false, without the field `userManagement.enabled`, and `previewMode` not true | 0 | Critical | set-up | |
| n8n before 1.0 | asks for no login | `userManagement.enabled` false, or no `userManagement` (before n8n had users) | none known | 0 | Critical | open in 0.150 | N V |
| Metabase | set-up not finished | `/`: `has-user-setup` false | true | 0 | Critical | set-up | S |
| Superset | visitors are administrators | the login page: role `Admin` with rights, the right `can_add` on users, or `List Users` in the menu | role `Public` without rights, or an empty menu on a page that names no roles | 0 | Critical | closed | S |
| SonarQube | anyone can create projects | `/api/authentication/validate`: `valid` true, and `/api/users/current` has global permissions | `valid` false, or an empty list | 1 or 2 | High | open before 8.6 | |
| SonarQube | login not required | `/api/authentication/validate`: `valid` true | `valid` false | 1 (shared) | High | closed; stays open when upgraded from before 8.6 | |
| Nexus | anonymous reading | `/service/rest/internal/ui/user` 200 without a login, and `/service/rest/v1/repositories` not empty | 401 or 403 with `X-Siesta-FaultId` on the first | 2 | Medium | open in 3.50 and 3.75, closed in 3.99 | S |
| Jupyter | no token or password | `/api/status` 200 | 403 with `message` and `reason` | 1 | Critical | closed | S |
| Redis Insight | reachable (it has no login), with databases saved | `/api/databases` (version 1: `/api/instance/`) 200, a list that is not empty | the same with an empty list | 1 or 2 | Critical | closed | S |
| Redis Insight | reachable, nothing saved in it | the same with an empty list | none | shared | Medium | open | N |
| Netdata | no login | `/api/v1/info` 200 | 412 or 451, or its own 403 on `/` (1.38) | 1 | Medium | open | S |
| Alertmanager | no login: alarms can be silenced | `/api/v2/status` 200 | none: with its login it is not recognised, but its own 401 is known | 1 | Medium | open | K N S |
| InfluxDB 1 | no login, or no administrator yet | `/query` without a query: 400 | 401 with `X-Influxdb-Version` and a JSON error | 1 | Critical | open | V |
| InfluxDB 2 | set-up not finished | `/api/v2/setup`: `allowed` true | false | 1 | Critical | set-up | V |
| Vault | not initialised | `/v1/sys/health`: `initialized` false | true | 0 | Critical | set-up, with a configuration of its own | |
| Vault | development mode | `/v1/sys/seal-status`: `storage_type` `inmem` or one of its kinds | another storage, and more than one key | 1 | Medium | open | P |
| OpenBao | not initialised | as Vault | as Vault | 0 | Critical | set-up, with a configuration of its own | |
| OpenBao | development mode | as Vault | as Vault | 1 | Medium | open | P |
| ActiveMQ | console without a login | `/admin/index.jsp` 200 with the console's title | 401 | 1 | Critical | closed | L S |
| ActiveMQ | message API without a login (CVE-2024-32114) | `/api/` 200 | 401 | 1 | Critical | open in 6.0.0 to 6.1.1 | L |
| Mailpit | no login | `/api/v1/webui` 200 with `MessageRelay.Enabled` | none: with its login it is not recognised, but its own 401 is known | 1 | Medium | open | K N S |
| Keycloak | no administrator, and strangers see the form | `/` has `name="stateChecker"` and `name="passwordConfirmation"` | `/` redirects to `/admin/`, says local access is required, or (before 24) links to the console without the form | 0 | Critical | closed | S |
| ownCloud | set-up not finished | `/` has `name="install"` with the value `true`, and `adminlogin` | the login form, its 400 for a name it does not trust, or `/status.php`: `installed` true | 0 | Critical | installs itself | S |
| phpMyAdmin | logs in to the database by itself | `/`: `logged_in:true`; or `/index.php?server=2`, asked when the list of servers names a user, or `/` is its own 401 | `logged_in:false` with the login form and no user in the list; or its own 401 (`auth_type:"http"`) for both | 1 | Critical | closed | S L |
| pgAdmin 4 | desktop mode, no login | `/` redirects to `/browser/`, which answers 200 | redirect to `/login` | 0 | Critical | closed | |
| Roundcube | installer left on: it shows the passwords | the login page has `id="login-addon"` with the warning | the login page without it | 0 | High | closed | P |
| FreshRSS | set-up not finished | `/i/`: the installer's list of steps, and no `auth_type` | `/i/` has `auth_type` | 0 | Critical | set-up | S |
| FreshRSS | lets everyone in without a login | `/i/`: `auth_type` `none`, or `http_auth` and the visitor is already somebody | `form` | 0 | High | closed | S |
| Cacti | set-up not finished, default password likely in use | `/` redirects to `/install/` (not followed) | the login form (`loginBody`, `login_username`) | 0 | High | set-up | P |
| WordPress | set-up not finished | `/` redirects to `/wp-admin/setup-config.php` or `install.php`, and so does `/wp-admin/` (in a sub folder the first is enough) | its generator tag, `Link` header or `X-Redirect-By`, or a redirect to `wp-login.php` | 1, only when weak | Critical | set-up | |
| Drupal | set-up not finished | `/` redirects to `/core/install.php` (not followed) | a page with Drupal's generator or its cache headers, and a title that does not end in "\| Drupal" | 0 | Critical | set-up | P |
| Joomla | set-up not finished | `/` redirects to `/installation/index.php`, whose title is that of the installer | a page with Joomla's generator, or 403 with the installer's title | 0 | Critical | set-up | P |
| GLPI | set-up not finished | a link to `install/install.php`; in 9.5 and 10.0 a redirect to it, and `/status.php` says that GLPI is not configured | a form to `/front/login.php` | 0 or 1 | Critical | set-up | P |

## P3c: open registration, and pages that may be public on purpose (20)

Info, so none of them changes the mark for the host. TeamCity and File Browser are High: there a new account gets at
what others have.

| Program | Weak when | Weak answer | Safe answer | Extra | Severity | As shipped | Marks |
|---|---|---|---|---|---|---|---|
| Gitea | anyone can ask for an account | `/user/sign_up` has `name="retype"`, or `/user/openid/register` leads to `/user/login/openid` | neither, 403 or 404 on the second, and no login through another service (`/user/oauth2/`) | 0 to 2 | Info | open (its image) | S |
| Forgejo | the same | as Gitea | as Gitea | 0 to 2 | Info | closed in 17, open in 1.20 | S |
| Gogs | anyone can make an account | `/user/sign_up` has `name="retype"` | the page without it | 1 | Info | open | |
| TeamCity | the same | `/login.html` links to `registerUser.html` (never asked for) | `/login.html` without the link | 1 (shared) | High | closed | L |
| File Browser | the same | `/`: `Signup` true and `LoginPage` true, and `AuthMethod` not `hook` | `Signup` false | 0 | High | closed | |
| Calibre-Web | the same | `/` links to the form, and `/register` is the form without an error | no link, or the form says that there is no mail server | 0 or 1 | Info | closed | S |
| Calibre-Web | anyone can look through the library | `/` is the list of books, without a login | `/` is the login page | 0 | Info | closed | S |
| FreshRSS | anyone can make an account | the login page links to the form; where anyone may read, `/i/?c=auth&a=register` is the form | the login page without the link, or FreshRSS refuses the form | 0 or 1 | Info | closed | L S |
| FreshRSS | anyone can read the articles | `/i/`: a visitor who is `anonymous`, on a page that is not the login form | the login form, or its own 403 | 0 | Info | closed | S |
| WordPress | anyone can make an account | `/wp-login.php?action=register` is the form, or for a network of sites `/wp-signup.php` is | `/wp-login.php?registration=disabled`, or the network's page says why not | 1 or 2 | Info | closed | |
| Drupal | anyone can ask for an account | `/user/register` is the form (`/index.php/user/register` when the first is a 404) | Drupal's own 403, or a redirect to its login | 1 or 2 | Info | closed in 12, with approval in 7 and 9.4 | L |
| Joomla | anyone can ask for an account | the form at `/?option=com_users&view=registration&tmpl=component` | Joomla's own 303 | 1 or 2 | Info | closed | |
| Grafana | anyone can make an account | `/`: `disableUserSignUp` false | true | 0 | Info | closed | S |
| Superset | anyone can make an account | `/`: registration true and `AUTH_TYPE` 1; before 6 the link after the login button | registration false, `AUTH_TYPE` 2 (LDAP), or the login form without the link | 0 | Info | closed | S |
| Superset | visitors have some rights | `/`: the visitor's role has rights; before 6 a menu that is not empty | a role without rights (6 and later) | 0 | Info | closed | S |
| Keycloak | anyone can register among its administrators | the realm `master`'s list `prompt_values_supported` has `create` | the list without it | 1 | Info | closed | S |
| Cacti | anyone can see graphs | `/graph_view.php` is the page of graphs | it is the login form | 1 | Info | closed | S |
| Node-RED | anyone can read the flows | `/settings` 200 with the permission `read` or `flows.read`, or its own 401 there and HEAD `/flows` 200 | 401 with `Bearer realm="Users"` | 1 or 2 | Info | closed | L |
| HedgeDoc | anyone can make an account | `/` has the button to `/register` | `/` without it, and no login through another service | 0 | Info | open | |
| HedgeDoc | anyone can write notes | the part of `/` for visitors starts with the link to `/new` (never asked for) | it starts with the login, or is empty | 0 | Info | open | |

Notes:

- **Order inside a program.** While a set-up row is weak, the program's other rows do not apply. The same holds
  where two rows are about one weakness: Grafana's "anyone can read" does not apply when `orgRole` is `Admin` or
  `Editor`, Dozzle's "no login" when its row for shell and actions is weak, and ActiveMQ's message API when the
  console is open.
- **n8n before 1.0** says that its set-up is done after someone chose to skip it, and is then open. Only those
  versions have the field `userManagement.enabled` (0.225.0 has it; 1.0.0 and 3.7.6 do not). With it,
  `showSetupOnFirstLoad` false means "cannot tell".
- **Pi-hole 6** does not give its version without the password. A Pi-hole whose version was not read is asked as
  version 6, and only an answer with the field `session` decides. The row for version 5 applies when a version 5
  was read.
- **Syncthing 1.23** answers 401 on every path once it has a password, and is then no longer recognised: K holds for
  that version only. From 1.27 `/` is the same page with and without a password, and only `/meta.js` tells.
- **Dozzle 4** has `authorizationNeeded` instead of `authProvider`, and neither shell nor actions: that row says
  safe.
- **Gitea before 1.14** shows the ordinary start page before it is set up, and Forgejo is newer than that.
- **Gitea and Forgejo without a user** are `probable`: the count is also 0 when every user is private. Of the three
  paths at most two are asked. The third says how many users there are, and is asked when the form is open.
- **File Browser behind a login proxy** (`AuthMethod` `proxy`) gives "cannot tell": whoever reaches the port past
  the proxy becomes administrator, and Sussus does not see whether that is possible.
- **Superset and Node-RED:** a `Public` role with some rights, and permissions `read`, are often meant that way. P3c
  has a row of its own for each. It is Info whatever the rights are: `Alpha` for visitors, which may write, looks the
  same as reading a chart.
- **InfluxDB 2** answers 401 on `/query`. The version decides which of the two paths is asked.
- **TeamCity** answers 401 on `/` when it is healthy, and its first start answers 503 or 401. The page is read
  whatever the status is.
- **A 429, 502, 503 or 504 is never a safe answer,** whatever its page says (since 2026-12-28): it is a proxy's, or
  the program is in maintenance. Drupal's maintenance mode and Joomla's offline mode give "cannot tell". Only
  **Vault and OpenBao** answer so themselves: sealed, their health path says with a 503 whether they are initialised.
- **Keycloak** shows the form only to a visitor it takes for local: on the host itself, or through a forwarder that
  does not add `X-Forwarded-For`. By address and by name can differ.
- **ActiveMQ** answers 200 on `/admin/` in 6.1.0 although its console asks for a login. Only `/admin/index.jsp`
  tells.
- **Titles and texts** were seen in English only. Where a page has a sign that is not text for people, the row uses
  that.

Seen while P3b was built (every program run in its newest version and an older one, open and closed):

- **Joomla** is Critical, not High as in the plan: its container images switch off the proof of access that a
  Joomla installed from the files asks for, and nothing tells the two apart. In 3.10 and 4.4 anyone can go through
  the installer again as long as the folder `installation` is there; 5.4 and 6.2 refuse (403).
- **A 401 is a proxy's**, unless the answer carries a sign of the program. That is why Alertmanager, Mailpit and Redis
  Insight have no safe answer, and Jupyter, InfluxDB 1 and Nexus need one. A finding of Alertmanager, Mailpit or
  Syncthing closes on a 401 on `/` only when the words of that answer are the program's own.
- **Gitea and Forgejo:** the first user is administrator also when they log in through GitHub or another service.
  Version 1.20 does not show such a login on a closed sign-up page, and is then called safe although nobody has
  registered. Where newer versions show one and the form is closed, the page about OpenID is not asked, and the
  answer is "cannot tell".
- **Forgejo** 1.20 that is not in English is still called Gitea when its owner has removed the footer.
- **Metabase** 0.42 always gives "cannot tell": its start page has the word for the set-up only since 0.43.
- **n8n** 3.7.6 with `N8N_PREVIEW_MODE=true` says that it needs no set-up although it has no owner.
- **SonarQube** answers 401 on `/api/users/current` when it asks for a login, so the path that never does is asked
  first: a 401 stops what else is asked of a program.
- **TeamCity** whose first start was left at the page for the database or the licence is open to a visitor, but gives
  "cannot tell": the licence page also comes in an upgrade, where a token is asked for. A restart brings it back to
  the page that is reported.
- **Vault and OpenBao** without the web page (`ui` is false unless the configuration says otherwise) name themselves
  nowhere on `/`, so nothing is said of them, also when anyone can still initialise them. A server that was set up with a single key gives "cannot tell" for development mode.
- **Roundcube** with the installer on and no configuration answers "Internal Error" on `/`, and nothing names it. With
  a login on `/installer/` alone the warning is still on its login page, and is still reported.
- **Drupal, GLPI and Gogs** behind a proxy that guards only `/core` or `/install` are reported although a visitor cannot
  finish the set-up. No page that Sussus may ask for shows it.
- **Drupal** whose installer was left at its last page has a site that is still called "Drupal", and in 10.1 anyone
  could go on there and make the administrator. A title that ends in "| Drupal" is therefore never safe: "cannot
  tell", also for a site whose owner chose that name.
- **WordPress** in a sub folder: `/wp-admin/` at the root is not its own, so a login in front of it is not seen. A page
  from an add-on that asks for an account in a form of its own (WooCommerce) is not looked for. With a `wp-config.php`
  and an empty database, a proxy that closes only `install.php` is not seen: the set-up is still reported as open.
- **phpMyAdmin** shows one server at a time, and only the first two are asked for. An open third one gives "cannot tell"
  when the list on a login page names its user, and is not seen when the first two ask for HTTP Basic.
- **FreshRSS** whose web server names the user (`http_auth`) is weak when the visitor already is somebody. When he is
  nobody, Sussus cannot see whether he could name himself with a header: always "cannot tell".
- **Netdata** with `allow dashboard from` or a bearer token is called closed. Single measurements as badges (with the
  first) and `/netdata.conf` can still be read, and in 2.x `/api/v3/info` with the name of the machine. The advice
  names the setting that closes everything.
- **Superset** writes a whole language file into its page, up to 700 KB before the part that counts. Sussus reads up to
  1 MB of an answer and keeps the first 128 KB and the last 32 KB. After the first 128 KB it waits five seconds more: a
  page that is slower, or never ends, is cut there. A sign that would have to be missing for the safe answer then gives
  "cannot tell".
- **OpenBao** got the two rows of Vault. From 2.2 it names itself; 2.0 and 2.1 were called Vault until their own page
  without the web interface was known, and would have lost the findings with the new name. A store made by a build from
  before that keeps an open finding of the Vault row on such a server: nothing closes it, and OpenBao's own is new
  beside it. No released version did that.
- **In a sub folder** (`/jupyter/`, `/git/`) only what `/` leads to is seen. A row that asks for a path of its own asks
  at the root, and says "cannot tell". The same goes for the rows of P3a.

Seen while P3c was built:

- **Gitea, Forgejo:** closing the form does not close registration with an OpenID, which has a setting of its own: a
  stranger made an account in 1.20.6, 1.27.3, 17.0.5 and 28.5.0 with the form closed. The installer of Gitea before 28
  turned it on, and so did that of Forgejo 1.20, but not that of 17.0.5. That is why a second path is asked.
- **A login through another service** (Gitea, Forgejo, HedgeDoc, Superset, Grafana that logs in by itself) gives "cannot
  tell": who gets an account is up to that service. Version 1.20 of Gitea and Forgejo does not show such a login and is
  called safe. A Gitea with only internal registration and an OpenID turned on is probably called open although it
  refuses (read in the source, not run).
- **FreshRSS** before 1.27.0 lets a stranger with an account become administrator (CVE-2025-54875; it worked in 1.23.0).
  The check is Info like the others and says so in its text. The version is read, so the CVE gets a finding of its
  own.
- **Cacti, WordPress, Drupal, Joomla and Keycloak** need a path of their own. In a sub folder only Cacti (`/cacti/`) and
  Keycloak (`/auth/`) are asked in the right place; the others give "cannot tell".
- **Keycloak** before 26.1 always gives "cannot tell", and so does Superset before 6 for visitors' rights when there are
  none to see.
- **Superset** as its container image comes cannot send e-mail, so a registration there is never finished. The check
  reports the setting.
- **Cacti's guest user** works although the user is disabled.
- **File Browser** gets no more security fixes: its owner archived it in 2026.
- **Not built:** the public FAQ of GLPI, and sign-up in Vaultwarden, which no page tells.

Seen while P3a was built:

- **Uptime Kuma:** HEAD `/metrics` answers 401 when it asks for a login, and in 1.10 and 1.12 also when the login is
  off. So 401 is safe only with a start page that 1.17 and later have; 1.13 to 1.16 give "cannot tell". Once its
  database is chosen, nothing says whether it has an administrator.
- **Plex** without an account answers 401 to other networks too, so 401 says nothing. `/identity` does. Sussus names a
  Plex that answers 401 on `/`.
- **Pi-hole 5** answers `/api/auth` with 404, or with its start page: no JSON, so the row for version 6 cannot be
  fooled by it.
- **Home Assistant** up to 2023.11 lists `trusted_networks` to every visitor, and from 2023.12 only to those it lets
  in. Until 2024.2 the list has the same form, so an older one that has it gives "cannot tell".
- **Pi-hole 6** refuses a visitor who uses a name that is not its own (401), and says in the same answer when it has
  no password. By address, or with its own name in the request, that visitor gets in. So the answer counts as open.
- **Uptime Kuma behind Traefik:** Traefik can show its own measurements at `/metrics` of every name. They look like
  Uptime Kuma's, but lack the header `X-Frame-Options`.
- **Grafana behind a proxy that signs everyone in** says that the visitor is signed in. Sussus sends no login, so that
  counts as open too.
- **qBittorrent's** login page has its title in the program's language. The form, not the title, says that it asks
  for a login.
- **SABnzbd** can ask with HTTP Basic (`html_login` off; seen in 4.0.3). That is a safe answer for both rows.
- **Dozzle** 5.2 to 5.8 says that it has no provider also when a user name and a password are set. Versions 6 to 10
  name no provider on the login page. Version 5 has actions and no shell.
- **Traefik:** the router `rest@internal` is missing both when the REST provider is closed and when the owner's own
  open route leads to it. The service of that name tells them apart. Version 2.0 shows neither.
- **Node-RED** whose `default` user has only the permission `write` answers 401 on `/settings`, and is called safe
  although a visitor can change the flows. No GET tells.
- **Ollama:** HEAD `/api/tags` is asked as well, since a proxy can let `/api/version` through and guard the rest.
- **Calibre-Web** in use that did not find its library when it started looks like a new one.

## Recognition that must come first

Done in P3a: Sonarr, Radarr and Prowlarr when they ask for a login and in older versions, AdGuard Home 1.0's login,
the start page of Pi-hole 4 and 5 by address, Transmission and Plex when they refuse the visitor, Uptime Kuma behind
a status page, Traefik 1.7, qBittorrent 4.1 and with VueTorrent, SABnzbd when it refuses the name or the network,
and the ports 9696, 19999 and 5540. Done in P3b:

- **Before they are set up:** WordPress, Drupal and Joomla. The redirect from `/` names them.
- **After they are set up:** WordPress and Joomla, by their generator tag, as `web-app-versions` reads it today.
  Without this the safe answer is never seen, and a finding never closes. Keycloak from 24 with an administrator, by
  the redirect to its console, for the same reason.
- **Redis Insight 2.42.0** has another title (`RedisInsight`); **GLPI** 9.5 and 10.0 before the set-up, and a FreshRSS
  whose owner gave it another name.
- **Vault 2.2.3** sends an empty page to a client that does not take compressed answers. It is named by where `/`
  leads and two headers.
- **Versions:** Netdata, TeamCity in use, Forgejo, and Nexus behind a proxy.

## Cannot be told with a GET that Sussus may send

- **Default passwords:** Grafana, SonarQube, Calibre-Web, GLPI, Cacti, ActiveMQ, the images of ownCloud and
  RabbitMQ, Superset's Docker Compose set-up, and older qBittorrent and File Browser.
- **Set-up:** AdGuard Home (the redirect does not name it), Gogs without a user, Nexus's wizard, Uptime Kuma without
  an administrator, Roundcube and Dolibarr that were never set up.
- **Other:** sign-up in Vaultwarden, a Jellyfin account without a password, a Dozzle that trusts a header from a
  login proxy, and Adminer, which lets a visitor name any database server by design.

Checks that exist already: Tomcat's Manager (`http-admin-panel`), Prometheus, Consul, etcd, CouchDB, Solr, Jenkins,
Kubernetes, Elasticsearch and the Docker API.
