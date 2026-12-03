"""An NFS server lists its exports to anyone (``showmount -e``).

Runs the safe NSE script ``nfs-showmount``, which asks rpcbind for mountd and
reads its export list (MOUNT EXPORT). Its port rule is port 111 or a service
named rpcbind/mountd, so the check applies there and not to 2049. Nmap's
output reaches the plugin as one line ("/path host host /path2 *"): a token
starting with "/" opens an export, the tokens after it are the clients
allowed to mount it. "*" (exports(5): all clients) or no client at all means
everyone.
"""

from __future__ import annotations

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    LocalizedText,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Severity,
)

SCRIPT = "nfs-showmount"
EVERYONE = frozenset({"*", "(everyone)", "0.0.0.0/0", "0.0.0.0/0.0.0.0", "::/0"})
MAX_EXPORTS = 50


def parse_exports(output: str) -> dict[str, list[str]]:
    """``{export path: allowed clients}``; empty for errors and "No NFS mounts"."""
    tokens = output.split()
    if not tokens or not tokens[0].startswith("/"):
        return {}
    exports: dict[str, list[str]] = {}
    current = ""
    for token in tokens[:2000]:
        clean = "".join(c for c in token if c.isprintable())[:120]
        if clean.startswith("/"):
            if len(exports) >= MAX_EXPORTS:
                break
            current = clean
            exports.setdefault(current, [])
        elif current:
            exports[current].append(clean)
    return exports


def open_to_everyone(clients: list[str]) -> bool:
    return not clients or any(c in EVERYONE for c in clients)


class NfsExports(Plugin):
    meta = PluginMeta(
        id="nfs-exports",
        name="NFS server lists its exports",
        category="service",
        severity=Severity.MEDIUM,
        # The list itself discloses paths and trusted clients (C:L). Whether a
        # share can actually be mounted is not tested.
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        cwe=("CWE-200",),
        description=(
            "The NFS mount daemon gives its export list to any client. It shows which "
            "directories are shared and with whom. An export to '*' can be mounted from any "
            "host that reaches the server; NFS without Kerberos trusts the user ids the client "
            "sends, so files are then readable, and often writable, by anyone."
        ),
        remediation=(
            "Export only to the hosts or networks that need each share (never '*'), keep "
            "root_squash, use sec=krb5p where possible, and firewall rpcbind (111), mountd and "
            "NFS (2049) from other networks."
        ),
        references=(
            "https://nmap.org/nsedoc/scripts/nfs-showmount.html",
            "https://man7.org/linux/man-pages/man5/exports.5.html",
        ),
        applies_to=AppliesTo(services=("rpcbind", "mountd"), ports=(111,)),
        requires=("nmap",),
        translations={
            "nb": LocalizedText(
                name="NFS-server viser eksportlisten sin",
                description=(
                    "NFS-monteringsdaemonen gir eksportlisten sin til alle klienter. Den viser "
                    "hvilke kataloger som deles, og med hvem. En eksport til '*' kan monteres fra "
                    "enhver vert som når serveren; NFS uten Kerberos stoler på bruker-ID-ene "
                    "klienten sender, så filene kan da leses, og ofte skrives, av hvem som helst."
                ),
                remediation=(
                    "Eksporter bare til vertene eller nettverkene som trenger hver enkelt deling "
                    "(aldri '*'), behold root_squash, bruk sec=krb5p der det er mulig, og skjerm "
                    "rpcbind (111), mountd og NFS (2049) mot andre nettverk med brannmur."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        outputs = await ctx.nse((SCRIPT,))
        exports = parse_exports(outputs.get(SCRIPT, ""))
        if not exports:
            return []
        world = [path for path, clients in exports.items() if open_to_everyone(clients)]
        lines = [f"{p} {' '.join(c[:10]) or '(everyone)'}" for p, c in exports.items()]
        summary = f"The NFS server listed {len(exports)} exports to an unauthenticated client"
        if world:
            summary += f"; exported to everyone: {', '.join(world[:5])}"
        return [
            Observation(
                summary=summary + ".",
                excerpt="\n".join(lines),
                request=f"NSE {SCRIPT} (MOUNT EXPORT via rpcbind)",
                confidence=Confidence.CONFIRMED,
                title="NFS export open to every host" if world else "",
            )
        ]


PLUGIN = NfsExports()
