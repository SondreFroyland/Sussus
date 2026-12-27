"""An rsync daemon lists its modules to anyone.

Daemon protocol (rsync csprotocol.txt): the server greets with
``@RSYNCD: <version>`` and the client answers with its own greeting. An empty
module name then asks for the listing, as ``rsync host::`` does
(clientserver.c, start_daemon_session(): an empty line or ``#list``). The daemon sends one
``name<TAB>comment`` line per listable module and ends with
``@RSYNCD: EXIT``. No module is ever requested, so no file is listed.
"""

from __future__ import annotations

import re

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

GREETING = b"@RSYNCD: 31.0\n"
LIST = b"\n"  # an empty module name: the daemon sends its module list
MAX_MODULES = 50
# Seconds to wait. rsyncd looks up the client's name before it greets
# ("reverse lookup" is on by default), and a lookup that times out upstream
# delays the greeting by several seconds.
GREETING_WAIT, LIST_WAIT = 12.0, 3.0
# send_listing() writes "%-15s\t%s\n" (rsync 3.0.9 to 3.4): the TAB of a
# module line is at column 15 or later.
TAB_COLUMN = 15
_SERVER = re.compile(rb"^@RSYNCD: ([0-9]{1,3})(?:\.[0-9]{1,3})?")
MAX_NAME = 64  # characters shown


_PLAIN = re.compile(r"[\x21-\x7e][\x20-\x7e]{0,63}")


def listing_lines(data: bytes) -> list[bytes]:
    """The lines of the listing in what the daemon sent after its greeting line.

    The daemon may first send a message of the day, whose lines a client cannot
    tell from module lines by format alone (clientserver.c says so). But
    exchange_protocols() always ends the motd with an extra newline, and a
    listing has no empty lines, so an empty line starts over: everything before
    it was the motd.
    """
    lines: list[bytes] = []
    for raw in data.split(b"\n")[:-1]:  # complete lines only
        line = raw.rstrip(b"\r")
        if line == b"@RSYNCD: EXIT":
            break  # the end of the listing
        if line:
            lines.append(line)
        else:
            lines = []
    return lines


def _module(line: bytes) -> str:
    """The name in a module line, else empty."""
    tab = line.find(b"\t")  # in bytes, as the daemon pads: "Ø" takes two
    if tab < TAB_COLUMN or line[:1] == b" ":
        return ""
    name = line[:tab].rstrip(b" ").decode("utf-8", "replace")[:MAX_NAME]
    return "".join(c if c.isprintable() else "?" for c in name)


def module_names(data: bytes) -> list[str] | None:
    """Module names in what the daemon sent after its greeting line; None when it
    refused (@ERROR)."""
    lines = listing_lines(data)
    if any(line.startswith(b"@ERROR") for line in lines):
        return None  # the daemon closes the connection after a real one
    return list(dict.fromkeys(name for line in lines if (name := _module(line))))[:MAX_MODULES]


def is_prose(data: bytes) -> bool:
    """Text with a TAB in it rather than a listing: some lines are no module lines, and no
    name is a plain word (a motd "Velkommen til filtjeneren på Øya<TAB>..." without the
    empty line after it)."""
    names = [_module(line) for line in listing_lines(data)]
    return "" in names and not any(_PLAIN.fullmatch(name) for name in names)


class RsyncModulesListed(Plugin):
    meta = PluginMeta(
        id="rsync-modules-listed",
        name="rsync daemon lists its modules without authentication",
        category="service",
        severity=Severity.MEDIUM,
        # The listing discloses what is shared; whether a module can also be
        # read without a password is not tested (no module is requested).
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        cwe=("CWE-200",),
        description=(
            "The rsync daemon sends its list of modules to any client. The names show what is "
            "shared, and modules without 'auth users' can be read (or written) by anyone, "
            "which this check does not test."
        ),
        remediation=(
            "Set 'list = no' on modules that need not be advertised, require 'auth users' with "
            "a secrets file on every module, and restrict 'hosts allow' to the clients that "
            "need the daemon."
        ),
        references=(
            "https://download.samba.org/pub/rsync/rsyncd.conf.5",
            "https://raw.githubusercontent.com/RsyncProject/rsync/master/csprotocol.txt",
            "https://github.com/RsyncProject/rsync/blob/master/clientserver.c",
        ),
        applies_to=AppliesTo(services=("rsync",), ports=(873,)),
        translations={
            "nb": LocalizedText(
                name="rsync-daemon viser modulene sine uten autentisering",
                description=(
                    "rsync-daemonen sender modullisten sin til alle klienter. Navnene viser hva "
                    "som deles, og moduler uten 'auth users' kan leses (eller skrives til) av hvem "
                    "som helst, noe denne kontrollen ikke tester."
                ),
                remediation=(
                    "Sett 'list = no' på moduler som ikke trenger å annonseres, krev 'auth users' "
                    "med en secrets-fil på alle moduler, og begrens 'hosts allow' til klientene "
                    "som trenger daemonen."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        async with ctx.tcp() as session:
            greeting = await session.read_until(b"\n", 1024, wait=GREETING_WAIT)
            match = _SERVER.match(greeting)
            if match is None:
                if not greeting:
                    return self.no_answer(ctx.service, "no rsync greeting")
                return []  # not an rsync daemon
            await session.send(GREETING + LIST)
            reply = await session.read_until(b"@RSYNCD: EXIT\n", 65536, wait=LIST_WAIT)
        # The greeting read may already hold the motd, or even the listing.
        answer = greeting.partition(b"\n")[2] + reply
        names = module_names(answer)
        if not names:
            if names is not None and b"@RSYNCD: EXIT" not in answer:
                return self.no_answer(ctx.service, "the module list was not answered to its end")
            return []
        if is_prose(answer):
            return self.no_answer(ctx.service, "the answer does not read as a module list")
        version = match.group(1).decode()
        return [
            Observation(
                summary=(
                    f"The rsync daemon (protocol {version}) listed {len(names)} modules to an "
                    f"unauthenticated client: {', '.join(names[:10])}."
                ),
                excerpt="\n".join(names),
                request="@RSYNCD: 31.0, then an empty module name (module list)",
                confidence=Confidence.CONFIRMED,
            )
        ]


PLUGIN = RsyncModulesListed()
