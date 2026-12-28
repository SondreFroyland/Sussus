"""Sussus's own list of products, and the answer to "which program is this?".

The library (``library.py``) knows many products but calls one program several
names, misses some, and takes a few for others. A row here gives a program one
name, says what the library calls it, and may say what its own page holds. A
row that recognises its page wins over the library.

A row may also say where the program's version is (``version.py``): on the pages it was
recognised by, or at a fixed path that is asked for once it is recognised.

Every row was read from the running program (docs/web-products.md, section 4), but for
those marked "library only". Every CPE was looked up in a synced database: "" when NVD
has none.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass
from typing import Final

from sussus.recognition.library import (
    Answer,
    Condition,
    Page,
    Recogniser,
    icon_hash,
    load,
    search,
)
from sussus.recognition.version import NUMBER, Version

# Other hosts' checks get their turn after this many recognisers: a page written to be
# slow costs about a second in all.
_BATCH: Final = 100
# A page with more names than this lists programs. They are not merged: that takes time
# that grows with the square of their number.
_MERGED: Final = 24


@dataclass(frozen=True, slots=True)
class Product:
    name: str
    cpe: str  # "vendor:product" as NVD writes it, or ""
    also: tuple[str, ...] = ()  # other names the library has for it (see ``_key``)
    when: Condition | None = None  # what its own answer holds
    # Programs whose pages it serves: the library then sees them, wrongly.
    instead_of: tuple[str, ...] = ()
    # Where its version is: tried in this order, the pages at hand first. A product whose
    # version another check reads (Prometheus) has none here.
    versions: tuple[Version, ...] = ()
    # It starts with a password that everyone knows, and shows no sign of it.
    default_password: bool = False
    # Paths ("/": the start page) whose answer can hold a password, a key or private names.
    secret: tuple[str, ...] = ()


# Asked for in this many places at most, for each of at most three programs.
MAX_VERSION_PATHS: Final = 2


PRODUCTS: Final[tuple[Product, ...]] = (
    Product(
        "Adminer",
        "adminer:adminer",
        when=["all", ["has", "title", "Adminer"], ["has", "body", "verifyVersion"]],
        versions=(
            Version(rf"verifyVersion, '{NUMBER}'"),
            Version(rf'class="version">{NUMBER}'),
        ),
    ),
    Product(
        "AdGuard Home",
        "adguard:adguardhome",
        ("adguard",),
        # The login page says "Login" and nothing else; the colour is the logo's. From 1.0
        # the logo is its icon, and the page has the key it keeps its theme under.
        [
            "all",
            ["has", "title", "Login"],
            [
                "any",
                [
                    "all",
                    ["has", "body", "safari-pinned-tab.svg"],
                    ["has", "body", 'color="#67B279"'],
                ],
                ["icon", 990409182],
                [
                    "all",
                    ["has", "body", "THEME_KEY = 'account_theme'"],
                    ["has", "body", 'href="assets/favicon.svg"'],
                ],
            ],
        ],
    ),
    Product(
        "Apache Superset",
        "apache:superset",
        versions=(Version(rf"version_string&#34;:\s{{0,5}}&#34;{NUMBER}"),),
        default_password=True,
        secret=("/",),
    ),
    Product(
        "Apache ActiveMQ",
        "apache:activemq",
        ("activemq",),
        ["hasi", "www-authenticate", 'realm="activemqrealm"'],
        default_password=True,
    ),
    Product(
        "Apache Tomcat",
        "apache:tomcat",
        ("tomcat",),
        ["any", ["has", "body", "<title>Apache Tomcat/"], ["has", "body", "<h3>Apache Tomcat/"]],
        versions=(Version(rf"<(?:title|h3)>Apache Tomcat/{NUMBER}"),),
    ),
    # Library only, like the other Atlassian rows.
    Product(  # library only
        "Atlassian Bamboo",
        "atlassian:bamboo",
        ("bamboo",),
        versions=(Version(rf"(?i)atlassian bamboo</a> version {NUMBER}"),),
    ),
    Product(  # library only
        "Atlassian Bitbucket",
        "atlassian:bitbucket",
        ("bitbucket",),
        versions=(Version(rf'id="product-version"[^<>]{{0,200}}>\s{{0,20}}{NUMBER}'),),
    ),
    Product(  # library only
        "Atlassian Confluence",
        "atlassian:confluence_server",
        ("confluence",),
        ["has", "body", 'name="confluence-base-url"'],
        versions=(Version(rf'<meta name="ajs-version-number" content="{NUMBER}"'),),
    ),
    Product(  # library only
        "Atlassian Jira",
        "atlassian:jira_server",
        ("jira",),
        ["has", "body", "jira.webresources"],
        versions=(Version(rf'title="JiraVersion" value="{NUMBER}"'),),
    ),
    Product(
        "Alertmanager",
        "prometheus:alertmanager",
        (),
        ["has", "body", "<title>Alertmanager</title>"],
        ("prometheus", "prometheustimeseriescollectionandprocessingserver"),
        # The answer holds its configuration as well: only the version is kept.
        (Version(rf'"revision":"[0-9a-f]{{1,64}}","version":"{NUMBER}"', path="/api/v2/status"),),
        secret=("/api/v2/status",),
    ),
    # Library only.
    Product(  # library only
        "Cacti",
        "cacti:cacti",
        versions=(
            Version(rf"<div class='versionInfo'>Version {NUMBER}"),
            Version(rf"var cactiVersion='{NUMBER}'"),  # in every language
        ),
        default_password=True,
    ),
    Product(
        "Calibre-Web",
        "janeczku:calibre-web",
        # Its owner can give it another title. The last one is a program of its own.
        when=[
            "any",
            ["has", "body", "<title>Calibre-Web |"],
            [
                "all",
                ["re", "body", '<body class="(?:login|newest) '],
                ["has", "body", '/static/css/upload.css"'],
                ["has", "body", 'id="main-nav"'],
                ["not", ["has", "title", "Calibre-Web Automated"]],
            ],
        ],
        default_password=True,
    ),
    Product(
        "Dozzle",
        "amirraminfar:dozzle",
        (),
        ["has", "body", "<title>Dozzle</title>"],
        versions=(Version(rf'"version":\s{{0,5}}"{NUMBER}', shows="<title>Dozzle</title>"),),
        secret=("/",),  # names of containers and users
    ),
    Product(
        "Drupal",
        "drupal:drupal",
        when=["re", "location", r"/core/install\.php$"],  # before it is set up
    ),
    Product(
        "File Browser",
        "filebrowser:filebrowser",
        versions=(Version(rf'"Version": ?"v?{NUMBER}"'),),  # the space: before 2.17
        default_password=True,  # older ones: a new one makes a random password
    ),
    Product(
        "Forgejo",
        "forgejo:forgejo",
        (),
        # The text is in the site's language, and can be turned off. Its files are asked for with
        # its version and that of the Gitea it is made from: ?v=11.0.16~gitea-1.22.0.
        [
            "any",
            ["has", "body", "Powered by Forgejo"],
            ["re", "body", r"\?v=[0-9][\w.+-]{0,40}~gitea-[0-9]"],
        ],
        ("gitea",),  # its cookie is still Gitea's
        versions=(
            Version(rf"\bVersion:\s{{1,40}}{NUMBER}"),
            Version(rf"\?v={NUMBER}[\w.+-]{{0,40}}~gitea-[0-9]"),
        ),
        secret=("/",),  # as for Gitea
    ),
    Product(
        "FortiGate",
        "fortinet:fortios",
        ("fortinetfortigatesslvpn", "fortinetfortiosmanagementinterface"),
    ),
    Product(
        "FreshRSS",
        "freshrss:freshrss",
        # Its own words in the page's script, whatever its owner calls it; its installer.
        when=[
            "any",
            ["has", "body", r'"help":"https:\/\/freshrss.github.io\/FreshRSS\/'],
            ["has", "body", 'name="apple-mobile-web-app-title" content="FreshRSS"'],
        ],
        versions=(
            Version(rf'"version":"{NUMBER}"\}},"shortcuts":'),
            Version(rf'Version</label>\s{{0,40}}<div class="group-controls">\s{{0,40}}{NUMBER}'),
        ),
        secret=("/",),
    ),
    Product(
        "Gitea",
        "gitea:gitea",
        versions=(Version(rf"\bVersion:\s{{1,40}}{NUMBER}"),),
        secret=("/",),  # its set-up form can hold the password of the database
    ),
    Product(
        "GLPI",
        "glpi-project:glpi",
        when=["re", "location", r"^install/install\.php$"],  # 10.0 before it is set up
        default_password=True,
    ),
    Product(
        "Gogs",
        "gogs:gogs",
        (),
        ["re", "set-cookie", r"(?m)^i_like_gog(?:s|its)="],  # the second before 0.11
    ),
    Product(
        "Grafana",
        "grafana:grafana",
        # oauth_auto_login: its login page leads straight to the login service, by way of its
        # own path for that. The path is named after the kind of service.
        when=[
            "all",
            ["status", 307],
            [
                "re",
                "location",
                r"/login/(generic_oauth$|(azuread|generic_oauth|git(hub|lab)|google|okta)\?redirectTo=)",
            ],
        ],
        versions=(
            Version(
                rf'"buildInfo":\{{[^{{}}]{{0,400}}"version":"{NUMBER}',
                editions=(
                    ('"edition":"Open Source"', "community"),
                    ('"edition":"Enterprise"', "enterprise"),
                ),
            ),
            Version(rf'"version":\s{{0,5}}"{NUMBER}', path="/api/health", shows='"database"'),
        ),
        default_password=True,
        secret=("/",),  # whoever is signed in, and keys of its add-ons
    ),
    Product(
        "HashiCorp Vault",
        "hashicorp:vault",
        ("vault",),
        # Where its page leads: 2.2.3 sends no page to a client that does not take compressed
        # answers. Nomad leads there too, without the two headers.
        [
            "all",
            ["status", 307],
            ["re", "location", "^/ui/$"],
            ["has", "header", "Cache-Control: no-store"],
            ["has", "header", "Strict-Transport-Security: max-age=31536000; includeSubDomains"],
        ],
        versions=(
            Version(
                rf'"version":"{NUMBER}',
                path="/v1/sys/health",
                shows='"sealed"',
                editions=(
                    (r'"version":"[\d.]{1,40}[^"]{0,60}\+ent', "enterprise"),
                    (r'"version":"[\d.]{1,40}"', "community"),
                ),
            ),
        ),
    ),
    Product(
        "HedgeDoc",
        "hedgedoc:hedgedoc",
        ("hedgedoccollaborativeeditor",),
        ["hasi", "header", "hedgedoc-version:"],
        versions=(Version(rf"(?i)^HedgeDoc-Version: {NUMBER}", part="header"),),
    ),
    Product(
        "Heimdall",
        "linuxserver:heimdall_application_dashboard",
        (),
        ["all", ["has", "body", "<title>Heimdall</title>"], ["has", "body", "heimdall-logo"]],
    ),
    Product("Home Assistant", "home-assistant:home-assistant"),
    Product(
        "InfluxDB",
        "influxdata:influxdb",
        ("influxdatainfluxdb",),
        ["re", "body", r"<title>InfluxDB(?: 2\.0)?</title>"],
        versions=(
            Version(rf"^X-Influxdb-Version: {NUMBER}", part="header"),
            Version(rf'"version": ?"v?{NUMBER}', path="/health", shows='"name":"influxdb"'),
        ),
    ),
    Product(
        "Jellyfin",
        "jellyfin:jellyfin",
        versions=(
            Version(
                rf'"Version":"{NUMBER}"',
                path="/System/Info/Public",
                shows='"ProductName":"Jellyfin',
            ),
        ),
    ),
    # Weekly releases have two numbers, LTS releases three; NVD tells them apart.
    Product(
        "Jenkins",
        "jenkins:jenkins",
        versions=(
            Version(
                rf"(?i)^X-Jenkins: {NUMBER}",
                part="header",
                editions=(
                    (r"(?i)^X-Jenkins: \d{1,6}\.\d{1,6}\.\d{1,6}$", "lts"),
                    (r"(?i)^X-Jenkins: \d{1,6}\.\d{1,6}$", "community"),
                ),
            ),
        ),
    ),
    Product(
        "Joomla",
        "joomla:joomla\\!",
        when=["any", ["has", "generator", "Joomla!"], ["has", "title", "Joomla Installer"]],
    ),
    Product(
        "Jupyter",
        "jupyter:jupyter_server",
        ("jupyternotebook", "jupyterlab"),
        # Its own refusal of a name or an address that is not local. Notebook 7 gives that page no
        # title: the header tells.
        [
            "any",
            ["has", "body", "<title>Jupyter Server</title>"],
            [
                "all",
                ["status", 403],
                ["re", "header", r"report-uri [^\s;]{0,200}/api/security/csp-report"],
            ],
        ],
        versions=(  # Notebook 4 to 6 has a server of its own; 7 runs on Jupyter Server 2.
            Version(
                rf'^\{{"version": "(?=[4-6]\.){NUMBER}"\}}', path="/api", cpe="jupyter:notebook"
            ),
            Version(rf'^\{{"version": "(?=[0-3]\.){NUMBER}"\}}', path="/api"),
        ),
        secret=("/",),  # its token, to whoever is logged in: by a proxy, that is everyone
    ),
    Product(
        "Keycloak",
        "redhat:keycloak",
        ("keycloakadmin",),
        [
            "any",
            # The way to its console, where "/" leads since 24 once it has an administrator.
            ["re", "location", r"/admin/master/console/$"],
            # The same with a hostname in its settings, asked by another name or by address:
            # its first answer leads to that name. Told by the headers it adds itself.
            [
                "all",
                ["status", 302],
                ["re", "location", r"^https?://[^/?#]{1,255}(/auth)?/admin/$"],
                ["has", "header", "X-Robots-Tag: none"],
                ["has", "header", "Referrer-Policy: no-referrer"],
                ["has", "header", "X-Content-Type-Options: nosniff"],
            ],
            [
                "all",
                ["status", 200],
                ["has", "title", "Keycloak Administration Console"],
            ],
            # Before 17 "/" is a page that sends the browser to /auth/.
            [
                "all",
                ["status", 200],
                ["has", "body", "Red Hat, Inc."],
                ["has", "body", '<meta http-equiv="refresh" content="0; url=/auth/" />'],
            ],
        ],
        secret=("/",),
    ),
    Product(
        "Mailpit",
        "axllent:mailpit",
        (),
        ["has", "body", "<title>Mailpit</title>"],
        versions=(Version(rf'data-version="{NUMBER}"'),),
    ),
    Product(
        "Metabase",
        "metabase:metabase",
        versions=(
            Version(
                rf'"version":\{{[^{{}}]{{0,200}}"tag":"{NUMBER}',
                # The first number is the licence, not a release: 0.66 is the open-source
                # edition, not an old version of the Enterprise one, which NVD lists as 1.x
                # (metabase.com/docs/latest/developers-guide/versioning).
                editions=(('"tag":"v?0[.]', "community"), ('"tag":"v?1[.]', "enterprise")),
            ),
        ),
        # The token of a set-up that is not finished. It answers every path with that page.
        secret=("/", "/favicon.ico"),
    ),
    # Library only.
    Product(  # library only
        "MikroTik RouterOS",
        "mikrotik:routeros",
        ("mikrotikrouteros", "routerosrouter"),
        versions=(Version(rf"<h1>RouterOS {NUMBER}"),),
    ),
    Product(
        "n8n",
        "n8n:n8n",
        versions=(
            # 3.x: {"dsn":"","environment":"development","release":"n8n@3.7.6"}
            Version(
                rf'"release":"n8n@{NUMBER}"',
                encoded=r'<meta name="n8n:config:sentry" content="([\w+/=]{1,2000})"',
            ),
            Version(rf'"versionCli":"{NUMBER}', path="/rest/settings"),
        ),
    ),
    Product(
        "Microsoft Exchange Server",
        "microsoft:exchange_server",
        ("microsoftexchangewebservice", "microsoftexchangeadmincenter", "outlookwebapplication"),
    ),
    Product(
        "Netdata",
        "netdata:netdata",
        ("netdatadashboard",),
        [
            "any",
            ["re", "server", "^Net[Dd]ata Embedded HTTP Server"],
            # Behind a proxy that writes its own name there.
            ["all", ["has", "body", "<title>Netdata</title>"], ["has", "body", "netdata-splash"]],
        ],
        versions=(Version(rf"^Net[Dd]ata Embedded HTTP Server {NUMBER}", part="server"),),
    ),
    Product(
        "Nextcloud",
        "nextcloud:nextcloud_server",
        ("nextcloudproduct",),
        ["all", ["has", "title", "Nextcloud"], ["has", "body", "data-requesttoken="]],
        versions=(
            Version(
                rf'"versionstring":"{NUMBER}',
                path="/status.php",
                shows='"productname":"Nextcloud"',
                editions=(('"edition":""', "community"), ('"edition":"Enterprise', "enterprise")),
            ),
        ),
        secret=("/",),  # its installation form can hold the password of the database
    ),
    Product(
        "Nexus Repository",
        "sonatype:nexus_repository_manager",
        (
            "nexus",
            "nexusrepositorymanager",
            "nexusrepositorymanagernrm",
            "sonatypenexusrepositorymanager",
        ),
        versions=(
            # Every file of its start page has it. A proxy puts its own name in Server.
            Version(rf"static/rapture/resources/[\w.-]{{1,60}}\?_v={NUMBER}"),
            Version(rf"^Server: Nexus/{NUMBER}", part="header"),
        ),
    ),
    Product(
        "Node-RED",
        "nodered:node-red",
        versions=(Version(rf'"version":"{NUMBER}', path="/settings", shows='"httpNodeRoot"'),),
    ),
    Product(
        "Ollama",
        "ollama:ollama",
        ("ollamallm",),
        ["all", ["has", "content-type", "text/plain"], ["has", "body", "Ollama is running"]],
        versions=(Version(rf'^\{{"version":"{NUMBER}"\}}', path="/api/version"),),
    ),
    # Vault under another name, with the same page around another program.
    Product(
        "OpenBao",
        "openbao:openbao",
        ("openbaowebui",),
        ["any", ["has", "title", "OpenBao"], ["has", "body", "<h1>OpenBao UI is not"]],
        instead_of=("hashicorpvault", "vault"),
        versions=(Version(rf'"version":"{NUMBER}', path="/v1/sys/health", shows='"sealed"'),),
    ),
    Product(
        "ownCloud",
        "owncloud:owncloud_server",
        (),
        ["all", ["has", "title", "ownCloud"], ["has", "body", "data-requesttoken="]],
        versions=(
            Version(
                rf'"versionstring":"{NUMBER}', path="/status.php", shows='"productname":"ownCloud"'
            ),
        ),
        default_password=True,
        secret=("/",),  # its installation form can hold two passwords
    ),
    Product(
        "pgAdmin 4",
        "pgadmin:pgadmin_4",
        ("pgadmin", "postgresqlpgadmin"),
        ["has", "set-cookie", "pga4_session="],
        versions=(Version(r"favicon\.ico\?ver=(\d{1,2})(\d\d)(\d\d)\b"),),
    ),
    Product(
        "phpMyAdmin",
        "phpmyadmin:phpmyadmin",
        versions=(Version(rf'\b(?:PMA_VERSION|version):"{NUMBER}'),),  # the first in 4.x
        secret=("/",),
    ),
    Product(
        "Pi-hole",
        "pi-hole:web_interface",
        (),
        # What versions 4 and 5 answer on / by address, until early 2022 at least.
        [
            "all",
            ["has", "body", "id='splashpage'"],
            ["has", "body", ": Your black hole for Internet advertisements"],
        ],
        versions=(
            Version(rf'"web_current":"{NUMBER}', path="/admin/api.php?versions"),
            # Has its own numbers and its own name in NVD (CVE-2020-8816, KEV).
            Version(
                rf'"core_current":"{NUMBER}',
                path="/admin/api.php?versions",
                cpe="pi-hole:pi-hole",
                part_name="Pi-hole core",
            ),
        ),
    ),
    Product(
        "Plex Media Server",
        "plex:media_server",
        ("plex", "plexserver"),
        [
            "all",
            ["has", "header", "X-Plex-Protocol: "],
            [
                "any",
                ["has", "body", ' myPlexSigninState="'],
                # It asks for a login.
                ["all", ["status", 401], ["has", "body", "'web/index.html'"]],
            ],
        ],
        versions=(
            Version(rf'<MediaContainer\b[^<>]{{0,400}} version="{NUMBER}', path="/identity"),
        ),
        secret=("/",),
    ),
    Product(
        "Portainer",
        "portainer:portainer",
        ("portainerdockermanagement",),
        versions=(Version(rf'"Version":"{NUMBER}', path="/api/status", shows='"InstanceID"'),),
    ),
    Product(
        "PrivateBin",
        "privatebin:privatebin",
        versions=(Version(rf"css/[\w./-]{{1,60}}\.css\?{NUMBER}"),),
    ),
    Product(
        "Prometheus",
        "prometheus:prometheus",
        ("prometheustimeseriescollectionandprocessingserver",),
    ),
    Product(
        "Prowlarr",
        "",
        when=[
            "any",
            ["has", "body", "window.Prowlarr = {"],
            # Older ones have that in a file of its own.
            ["all", ["has", "body", "<title>Prowlarr</title>"], ["has", "body", '/initialize.js"']],
            ["has", "title", "Login - Prowlarr"],
            ["hasi", "www-authenticate", 'realm="prowlarr"'],
        ],
    ),
    Product(
        "qBittorrent",
        "qbittorrent:qbittorrent",
        ("qbittorrentwebui",),
        [
            "any",
            ["has", "title", "qBittorrent WebUI"],
            # Before 4.2 the program's page has its version in the title, and the login page's
            # title is in the language of the program.
            [
                "all",
                ["has", "title", "qBittorrent"],
                ["any", ["has", "body", 'id="desktop"'], ["has", "body", 'id="loginform"']],
            ],
            # Another front for it, that many use: the same page with a login and without.
            ["has", "body", 'name="description" content="VueTorrent"'],
        ],
        versions=(Version(rf"<title>qBittorrent {NUMBER} "),),
        default_password=True,
        secret=("/",),  # its cookie opens the API
    ),
    Product(
        "RabbitMQ",
        "vmware:rabbitmq",
        versions=(Version(rf'^"{NUMBER}"$', path="/api/version"),),  # from 4.x on
        default_password=True,
    ),
    Product(
        "Radarr",
        "",
        when=[
            "any",
            ["has", "body", "window.Radarr = {"],
            # Older ones have that in a file of its own.
            ["all", ["has", "body", "<title>Radarr</title>"], ["has", "body", '/initialize.js"']],
            ["has", "title", "Login - Radarr"],
            ["hasi", "www-authenticate", 'realm="radarr"'],
        ],
    ),
    Product(
        "Redis Insight",
        "",
        (),
        ["re", "body", "<title>Redis ?Insight</title>"],  # one word in 2.42
        versions=(Version(rf'window\.appInfo = \{{"version":"{NUMBER}"'),),
    ),
    Product(
        "Roundcube",
        "roundcube:webmail",
        ("roundcubewebmail",),
        versions=(Version(r'"rcversion":(\d{1,2})(\d\d)(\d\d)\b'),),
    ),
    Product(
        "SABnzbd",
        "sabnzbd:sabnzbd",
        when=[
            "any",
            ["hasi", "www-authenticate", 'realm="sabnzbd"'],
            [  # it refuses the visitor's network, or the name it was asked by
                "all",
                ["status", 403],
                [
                    "any",
                    ["has", "body", "https://sabnzbd.org/access-denied"],
                    ["has", "body", "https://sabnzbd.org/hostname-check"],
                ],
            ],
        ],
        versions=(Version(rf"/staticcfg/[\w./-]{{1,60}}\?v={NUMBER}"),),
        secret=("/",),  # its API key
    ),
    Product(
        "Sonarr",
        "sonarr:sonarr",
        (),
        [
            "any",
            ["has", "body", "<title>Sonarr</title>"],
            ["has", "title", "Login - Sonarr"],
            ["hasi", "www-authenticate", 'realm="sonarr"'],
        ],
        versions=(
            # Version 4, then 3. The same answer holds the API key: only the version
            # leaves ``version.read``.
            Version(
                rf'"version": ?"{NUMBER}"',
                path="/initialize.json",
                shows='"instanceName"',
            ),
            Version(rf"\bversion: '{NUMBER}", path="/initialize.js", shows="window.Sonarr"),
        ),
        secret=("/initialize.json", "/initialize.js"),
    ),
    Product(
        "SonarQube",
        "sonarsource:sonarqube",
        ("sonarqubes",),
        versions=(Version(rf"\A{NUMBER}\s?\Z", path="/api/server/version"),),
        default_password=True,
    ),
    Product(
        "Syncthing",
        "syncthing:syncthing",
        (),
        ["has", "header", "X-Syncthing-Version:"],
        versions=(Version(rf"^X-Syncthing-Version: {NUMBER}", part="header"),),
        secret=("/",),  # its cookie opens the API when there is no password
    ),
    Product(
        "TeamCity",
        "jetbrains:teamcity",
        ("jetbrainsteamcity",),
        # On every answer, the maintenance page of a server that is not set up included. A
        # proxy can leave it out; the start page's 401 has the name as well.
        [
            "any",
            ["has", "header", "Teamcity-Node-Id:"],
            ["has", "www-authenticate", 'Basic realm="TeamCity"'],
        ],
        versions=(
            Version(rf">\s{{0,40}}TeamCity {NUMBER}"),
            # Once it is set up, its start page only says that a login is needed.
            Version(rf'class="vWord">Version</span> {NUMBER}', path="/login.html"),
        ),
    ),
    Product(
        "Traefik",
        "traefik:traefik",
        # The dashboards of 3.8 and of 1.7; the library knows those between.
        when=[
            "any",
            ["all", ["has", "title", "Traefik Proxy"], ["has", "body", "window.APIUrl"]],
            [
                "all",
                ["has", "title", "Traefik"],
                ["has", "body", "./assets/images/traefik.icon.png"],
            ],
        ],
        versions=(Version(rf'"Version":"{NUMBER}', path="/api/version", shows='"Codename"'),),
    ),
    Product(
        "Transmission",
        "transmissionbt:transmission",
        (),
        [
            "any",
            ["has", "server", "Transmission"],
            ["has", "title", "Transmission Web Interface"],
            ["has", "www-authenticate", 'realm="Transmission"'],  # through a proxy
        ],
    ),
    Product(
        "UniFi Network",
        "ui:unifi_network_application",
        (),
        [
            "any",
            ["has", "set-cookie", "unifises="],
            ["has", "body", "<title>UniFi Network</title>"],
        ],
        versions=(Version(rf'"server_version":"{NUMBER}', path="/status"),),
    ),
    Product(
        "Uptime Kuma",
        "uptime-kuma_project:uptime-kuma",
        # A status page, which it can show first, has a title of its own.
        when=["all", ["has", "body", "window.preloadData ="], ["has", "body", "/api/status-page/"]],
    ),
    Product(
        "Vaultwarden",
        "dani-garcia:vaultwarden",
        (),
        ["has", "title", "Vaultwarden"],
        ("bitwarden", "bitwardenvault", "bitwardenwebvault"),
        versions=(  # Not /api/config, whose version is Bitwarden's.
            Version(rf'\A"{NUMBER}"\s?\Z', path="/api/version"),
        ),
    ),
    # Its version, Drupal's and Joomla's are read by web-app-versions.
    Product(
        "WordPress",
        "wordpress:wordpress",
        when=[
            "any",
            ["re", "generator", r"(?m)^WordPress(?: \d|$)"],
            ["has", "header", 'rel="https://api.w.org/"'],
            ["has", "header", "X-Redirect-By: WordPress"],
            ["re", "location", r"/wp-admin/(?:setup-config|install)\.php"],  # not set up
        ],
    ),
)


@dataclass(frozen=True, slots=True)
class Recognised:
    name: str
    cpe: str  # "" when neither the row nor the library knows it
    by: tuple[str, ...]  # what recognised it: library ids, "sussus" for an own row
    versions: tuple[Version, ...] = ()  # where it says its version
    default_password: bool = False


def _key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower()) or name


_ROWS: Final = {key: row for row in PRODUCTS for key in (_key(row.name), *row.also)}
_PART_OF: Final = {v.cpe: row.cpe for row in PRODUCTS for v in row.versions if v.part_name}


def _merge(names: Collection[str]) -> dict[str, str]:
    """Which name each one goes under: "Synology" and "Synology DiskStation" are one."""
    under: dict[str, str] = {}
    if len(names) > _MERGED:
        return {name: name for name in names}
    for name in sorted(names, key=lambda n: (-len(_key(n)), n)):
        key = _key(name)
        longer = (other for other in under if len(key) >= 4 and key in _key(other))
        under[name] = next(longer, name)
    return under


def shown_by(product: str) -> str:
    """The product of the program that ``product`` is a part of, read from the same answer
    (Pi-hole's core); ``product`` itself when it is no part."""
    return _PART_OF.get(product, product)


def secrets_of(program: str) -> tuple[str, ...]:
    """The paths of ``program`` whose answer can hold a secret, without their queries."""
    row = _ROWS.get(_key(program))
    return () if row is None else row.secret


def version_paths(program: str) -> tuple[str, ...]:
    """The paths that are asked for the version of ``program``."""
    row = _ROWS.get(_key(program))
    return () if row is None else tuple(v.path for v in row.versions if v.path)


async def recognise(
    answers: Sequence[Answer],
    icons: Iterable[bytes] = (),
    recognisers: Iterable[Recogniser] | None = None,
) -> list[Recognised]:
    """The programs these answers of one service come from, by name.

    What a page says counts for more than its icon: programs of one vendor or one
    framework share icons. More than a few names is a page that lists programs, a
    honeypot or a catch-all: none of them can be trusted."""
    pages = [Page(answer) for answer in answers]
    hashes = frozenset(icon_hash(icon) for icon in icons)
    rows = [Recogniser(_key(p.name), p.name, p.cpe, p.when) for p in PRODUCTS if p.when]
    own = {_ROWS[r.id].name for r in search(pages, hashes, rows)}
    wrong = {name for row in PRODUCTS if row.name in own for name in row.instead_of}
    own = {name for name in own if _key(name) not in wrong}

    found: dict[str, list[Recogniser]] = {}
    on_page = set(own)
    library = load() if recognisers is None else tuple(recognisers)
    for start in range(0, len(library), _BATCH):
        for hit in search(pages, hashes, library[start : start + _BATCH]):
            key = _key(hit.name)
            if key not in wrong:
                name = _ROWS[key].name if key in _ROWS else key
                found.setdefault(name, []).append(hit)
                if name not in on_page and search(pages, frozenset(), [hit]):
                    on_page.add(name)
        await asyncio.sleep(0)
    if on_page:
        found = {name: hits for name, hits in found.items() if name in on_page}
    for name in own:
        found.setdefault(name, [])

    # A name inside a longer one gives way to it (Prometheus Pushgateway is not
    # Prometheus), unless its row recognised the page itself.
    groups: dict[str, list[str]] = {}
    for name, longest in _merge([name for name in found if name not in own]).items():
        groups.setdefault(longest, []).append(name)
    groups.update({name: [name] for name in own})
    known = {row.name: row for row in PRODUCTS}
    out = []
    for longest, names in groups.items():
        hits = [hit for name in names for hit in found[name]]
        by = (*(["sussus"] if longest in own else []), *sorted(hit.id for hit in hits))
        if longest in known:
            row = known[longest]
            out.append(Recognised(longest, row.cpe, by, row.versions, row.default_password))
        else:
            # A template's own name reads better than an entry in a collection.
            best = min(found[longest], key=lambda hit: ("#" in hit.id, not hit.cpe, hit.id))
            out.append(Recognised(best.name, best.cpe, by))
    return sorted(out, key=lambda r: r.name.lower())
