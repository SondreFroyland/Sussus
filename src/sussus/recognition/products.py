"""Sussus's own list of products, and the answer to "which program is this?".

The library (``library.py``) knows many products but calls one program several
names, misses some, and takes a few for others. A row here gives a program one
name, says what the library calls it, and may say what its own page holds. A
row that recognises its page wins over the library.

Every row was read from the running program (docs/web-products.md, section 4);
FortiGate, Exchange and Forgejo only from the library. Every CPE was looked up in a
synced database: "" when NVD has none.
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


PRODUCTS: Final[tuple[Product, ...]] = (
    Product("Adminer", "adminer:adminer"),
    Product(
        "AdGuard Home",
        "adguard:adguardhome",
        ("adguard",),
        # The login page says "Login" and nothing else; the colour is the logo's.
        [
            "all",
            ["has", "title", "Login"],
            ["has", "body", "safari-pinned-tab.svg"],
            ["has", "body", 'color="#67B279"'],
        ],
    ),
    Product(
        "Apache ActiveMQ",
        "apache:activemq",
        ("activemq",),
        ["hasi", "www-authenticate", 'realm="activemqrealm"'],
    ),
    Product(
        "Alertmanager",
        "prometheus:alertmanager",
        (),
        ["has", "body", "<title>Alertmanager</title>"],
        ("prometheus", "prometheustimeseriescollectionandprocessingserver"),
    ),
    Product(
        "Calibre-Web",
        "janeczku:calibre-web",
        (),
        ["has", "body", "<title>Calibre-Web |"],
    ),
    Product("Dozzle", "amirraminfar:dozzle", (), ["has", "body", "<title>Dozzle</title>"]),
    Product("File Browser", "filebrowser:filebrowser"),
    Product(
        "Forgejo",
        "forgejo:forgejo",
        (),
        ["has", "body", "Powered by Forgejo"],
        ("gitea",),  # its cookie is still Gitea's
    ),
    Product(
        "FortiGate",
        "fortinet:fortios",
        ("fortinetfortigatesslvpn", "fortinetfortiosmanagementinterface"),
    ),
    Product("Gitea", "gitea:gitea"),
    Product("Gogs", "gogs:gogs", (), ["has", "set-cookie", "i_like_gogs="]),
    Product("Grafana", "grafana:grafana"),
    Product("HashiCorp Vault", "hashicorp:vault", ("vault",)),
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
        ["has", "body", "<title>InfluxDB</title>"],
    ),
    Product("Jellyfin", "jellyfin:jellyfin"),
    Product("Jupyter", "jupyter:jupyter_server", ("jupyternotebook", "jupyterlab")),
    Product("Keycloak", "redhat:keycloak", ("keycloakadmin",)),
    Product("Mailpit", "axllent:mailpit", (), ["has", "body", "<title>Mailpit</title>"]),
    Product("Metabase", "metabase:metabase"),
    Product("n8n", "n8n:n8n"),
    Product(
        "Microsoft Exchange Server",
        "microsoft:exchange_server",
        ("microsoftexchangewebservice", "microsoftexchangeadmincenter", "outlookwebapplication"),
    ),
    Product(
        "Netdata",
        "netdata:netdata",
        ("netdatadashboard",),
        ["has", "server", "Netdata Embedded HTTP Server"],
    ),
    Product(
        "Nextcloud",
        "nextcloud:nextcloud_server",
        ("nextcloudproduct",),
        ["all", ["has", "title", "Nextcloud"], ["has", "body", "data-requesttoken="]],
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
    ),
    Product("Node-RED", "nodered:node-red"),
    Product(
        "Ollama",
        "ollama:ollama",
        ("ollamallm",),
        ["all", ["has", "content-type", "text/plain"], ["has", "body", "Ollama is running"]],
    ),
    Product(
        "ownCloud",
        "owncloud:owncloud_server",
        (),
        ["all", ["has", "title", "ownCloud"], ["has", "body", "data-requesttoken="]],
    ),
    Product(
        "pgAdmin 4",
        "pgadmin:pgadmin_4",
        ("pgadmin", "postgresqlpgadmin"),
        ["has", "set-cookie", "pga4_session="],
    ),
    Product("phpMyAdmin", "phpmyadmin:phpmyadmin"),
    Product("Pi-hole", "pi-hole:web_interface"),
    Product("Plex Media Server", "plex:media_server", ("plex", "plexserver")),
    Product("Portainer", "portainer:portainer", ("portainerdockermanagement",)),
    Product(
        "Prometheus",
        "prometheus:prometheus",
        ("prometheustimeseriescollectionandprocessingserver",),
    ),
    Product("Prowlarr", "", (), ["has", "body", "window.Prowlarr = {"]),
    Product(
        "qBittorrent",
        "qbittorrent:qbittorrent",
        ("qbittorrentwebui",),
        ["has", "title", "qBittorrent WebUI"],
    ),
    Product("RabbitMQ", "vmware:rabbitmq"),
    Product("Radarr", "", (), ["has", "body", "window.Radarr = {"]),
    Product("Redis Insight", "", (), ["has", "body", "<title>Redis Insight</title>"]),
    Product("Roundcube", "roundcube:webmail", ("roundcubewebmail",)),
    Product("Sonarr", "sonarr:sonarr", (), ["has", "body", "<title>Sonarr</title>"]),
    Product("SonarQube", "sonarsource:sonarqube", ("sonarqubes",)),
    Product("Syncthing", "syncthing:syncthing", (), ["has", "header", "X-Syncthing-Version:"]),
    Product("TeamCity", "jetbrains:teamcity", ("jetbrainsteamcity",)),
    Product("Traefik", "traefik:traefik"),
    Product(
        "Transmission",
        "transmissionbt:transmission",
        (),
        ["any", ["has", "server", "Transmission"], ["has", "title", "Transmission Web Interface"]],
    ),
    Product("Uptime Kuma", "uptime-kuma_project:uptime-kuma"),
    Product(
        "Vaultwarden",
        "dani-garcia:vaultwarden",
        (),
        ["has", "title", "Vaultwarden"],
        ("bitwarden", "bitwardenvault", "bitwardenwebvault"),
    ),
)


@dataclass(frozen=True, slots=True)
class Recognised:
    name: str
    cpe: str  # "" when neither the row nor the library knows it
    by: tuple[str, ...]  # what recognised it: library ids, "sussus" for an own row


def _key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower()) or name


_ROWS: Final = {key: row for row in PRODUCTS for key in (_key(row.name), *row.also)}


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
            out.append(Recognised(longest, known[longest].cpe, by))
        else:
            # A template's own name reads better than an entry in a collection.
            best = min(found[longest], key=lambda hit: ("#" in hit.id, not hit.cpe, hit.id))
            out.append(Recognised(best.name, best.cpe, by))
    return sorted(out, key=lambda r: r.name.lower())
