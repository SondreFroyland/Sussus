"""An NFS server lists its exports to anyone (``showmount -e``).

Runs the safe NSE script ``nfs-showmount``, which asks rpcbind for mountd and
reads its export list (MOUNT EXPORT). Its port rule is port 111 or a service
named rpcbind/mountd. The check applies to rpcbind only: without version detection in
the same run, as here, the script crashes on mountd's own port (Nmap 7.94). Nmap's
output reaches the plugin as one line ("/path host host /path2 *"): a token
starting with "/" opens an export, the tokens after it are the clients
allowed to mount it. "*" (exports(5): all clients) or no client at all means
everyone.

The script prints nothing at all when it fails, which is what it does both where
there is no NFS (rpcbind alone is common) and where mountd hangs or is filtered
(seen with Nmap 7.94 against rpcbind and a stopped rpc.mountd). So an empty answer
is followed by one question to rpcbind itself, the one the script starts with: the
list of registered programs (PMAPPROC_DUMP, RFC 1833 section 3.2). No mountd in it
means no exports; anything else is a gap, not "nothing found".
"""

from __future__ import annotations

import struct

from sussus.plugins.api import (
    MAX_SCRIPT_OUTPUT,
    AppliesTo,
    Confidence,
    LocalizedText,
    NoResult,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Session,
    Severity,
)

SCRIPT = "nfs-showmount"
EVERYONE = frozenset({"*", "(everyone)", "0.0.0.0/0", "0.0.0.0/0.0.0.0", "::/0"})
MAX_SHOWN = 50
MAX_TOKENS = 20000
PORTMAP, MOUNTD = 100000, 100005  # program numbers
XID = 0x53555353
MAX_REPLY = 65536
MAX_FRAGMENTS = 16
# A call (RFC 5531 section 9): xid, CALL, RPC version 2, program, version 2,
# PMAPPROC_DUMP, then empty credentials and an empty verifier (AUTH_NONE).
DUMP_CALL = struct.pack("!10I", XID, 0, 2, PORTMAP, 2, 4, 0, 0, 0, 0)


def parse_exports(output: str) -> dict[str, list[str]]:
    """``{export path: allowed clients}``; empty for errors and "No NFS mounts"."""
    tokens = output.split()
    if not tokens or not tokens[0].startswith("/"):
        return {}
    exports: dict[str, list[str]] = {}
    current = ""
    for token in tokens[:MAX_TOKENS]:
        clean = "".join(c for c in token if c.isprintable())[:120]
        if clean.startswith("/"):
            current = clean
            exports.setdefault(current, [])
        elif current:
            exports[current].append(clean)
    return exports


def open_to_everyone(clients: list[str]) -> bool:
    return not clients or any(c in EVERYONE for c in clients)


async def read_record(session: Session) -> bytes:
    """One RPC message over TCP (record marking, RFC 5531 section 11); empty when cut short."""
    message = b""
    for _ in range(MAX_FRAGMENTS):
        header = await session.read_exactly(4, wait=5.0)
        if len(header) < 4:
            return b""
        (mark,) = struct.unpack("!I", header)
        size = mark & 0x7FFFFFFF
        if len(message) + size > MAX_REPLY:
            return b""
        fragment = await session.read_exactly(size, wait=5.0) if size else b""
        if len(fragment) < size:
            return b""
        message += fragment
        if mark & 0x80000000:
            return message
    return b""


def registered_programs(reply: bytes) -> set[int] | None:
    """The program numbers in the answer to :data:`DUMP_CALL`; None if it is not one."""
    words = struct.unpack(f"!{len(reply) // 4}I", reply[: len(reply) // 4 * 4])
    # xid, REPLY, MSG_ACCEPTED, the verifier's flavour and length, SUCCESS
    if len(words) < 7 or words[:3] != (XID, 1, 0) or words[4] % 4 or words[4] > 400:
        return None
    pos = 5 + words[4] // 4
    if words[pos : pos + 1] != (0,):
        return None
    programs: set[int] = set()
    pos += 1
    while words[pos : pos + 1] == (1,) and pos + 5 <= len(
        words
    ):  # program, version, protocol, port
        programs.add(words[pos + 1])
        pos += 5
    return programs if words[pos : pos + 1] == (0,) else None  # the list has an end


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
        applies_to=AppliesTo(services=("rpcbind",), ports=(111,)),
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
        output = outputs.get(SCRIPT, "").strip()
        exports = parse_exports(output)
        cut = len(outputs.get(SCRIPT, "")) >= MAX_SCRIPT_OUTPUT - 1  # a space at the cut is gone
        if cut and len(exports) > 1:
            exports.popitem()  # its clients may be behind the cut, and no clients means everyone
        if not exports:
            if output and not output.startswith("ERROR"):
                return []  # "No NFS mounts available"
            return await self.without_a_list(ctx)
        world = [path for path, clients in exports.items() if open_to_everyone(clients)]
        shown = list(exports)
        if len(shown) > MAX_SHOWN:  # the ones open to everyone first
            shown = [*world, *(p for p in shown if p not in set(world))][:MAX_SHOWN]
        lines = [f"{p} {' '.join(exports[p][:10]) or '(everyone)'}" for p in shown]
        if len(exports) > len(shown):
            lines.append(f"... and {len(exports) - len(shown)} more")
        summary = f"The NFS server listed {len(exports)} exports to an unauthenticated client"
        if world:
            summary += f"; exported to everyone: {', '.join(world[:5])}"
        found = [
            Observation(
                summary=summary + ".",
                excerpt="\n".join(lines),
                request=f"NSE {SCRIPT} (MOUNT EXPORT via rpcbind)",
                confidence=Confidence.CONFIRMED,
                title="NFS export open to every host" if world else "",
            )
        ]
        if cut:
            raise NoResult(f"the export list was longer than {len(exports)} exports", found)
        return found

    async def without_a_list(self, ctx: ProbeContext) -> list[Observation]:
        """The script failed: because there is no mountd, or because it got no answer?"""
        async with ctx.tcp() as session:
            await session.send(struct.pack("!I", 0x80000000 | len(DUMP_CALL)) + DUMP_CALL)
            programs = registered_programs(await read_record(session))
        if programs is None:
            return self.no_answer(ctx.service, "rpcbind did not list its programs")
        if MOUNTD in programs:
            raise NoResult("mountd gave no export list (it hangs, or its port is filtered)")
        return []


PLUGIN = NfsExports()
