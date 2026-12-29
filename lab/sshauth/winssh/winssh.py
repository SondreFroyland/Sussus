"""SYNTHETIC, NOT WINDOWS. An SSH server that answers like a Windows host (.188).

It names itself ``OpenSSH_for_Windows_9.5``, lets the lab's scan key in and answers the
``reg.exe`` commands of docs/ssh-windows.md 3.2, docs/ssh-windows-config.md 3.1 and
docs/ssh-windows-programs.md section 3 from answers.json, which make_answers.py writes: from
recordings of a real Server 2022 host, and a list of programs of its own. It runs nothing:
any other command gets cmd.exe's "is not recognized". A shell, SFTP or another subsystem,
and a request to forward a port, are refused. Each of them stands in the command log for the
test to find. (A command that is not UTF-8 does not: asyncssh refuses it by itself.)
answers.json holds two states of the host, and the file ``state`` beside it says which one
answers: ``behind`` (November 2026's updates, weak settings and old programs) or ``updated``
(the recordings as they are, and later programs).

The logs have the form of the other SSH login targets, so that one test reads them all:
sshd's lines for a connection and an authentication attempt on stdout (docker logs), and
``<UTC time> TAB <account> TAB tty=yes|no TAB <command>`` in commands.log, where
``<shell>``, ``<subsystem NAME>`` and ``<forward ...>`` stand for the other requests.

    python -I -B winssh.py ANSWERS HOST_KEY AUTHORIZED_KEYS COMMANDS_LOG [ADDRESS PORT]
"""

from __future__ import annotations

import asyncio
import json
import sys
import warnings
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

with warnings.catch_warnings():
    warnings.simplefilter("ignore")  # asyncssh names DSA types at import
    import asyncssh

VERSION = "OpenSSH_for_Windows_9.5"
ACCOUNT = "sussus-scan"
STATES = ("behind", "updated")


def load(path: Path) -> dict[str, dict[str, Any]]:
    """The answers of each state: command text -> exit, stdout and, of a setting, stderr."""
    states = json.loads(path.read_text(encoding="utf-8"))["states"]
    if set(states) != set(STATES):
        raise ValueError(f"{path}: expected the states {STATES}")
    return dict(states)


# (account, what it asked for, its terminal's name or None) -> a line in commands.log
Log = Callable[[str, str, str | None], None]
Process = Callable[[asyncssh.SSHServerProcess[bytes]], Awaitable[None]]


class _Session(asyncssh.SSHServerProcess[bytes]):
    def __init__(self, process: Process, log: Log) -> None:
        super().__init__(process, None, 0, False)  # no SFTP, no scp
        self._log = log

    def subsystem_requested(self, subsystem: str) -> bool:
        user = self.get_extra_info("username")
        self._log(user, f"<subsystem {subsystem}>", self.term_type)
        return False


class _Server(asyncssh.SSHServer):
    def __init__(self, keys: list[asyncssh.SSHKey], process: Process, log: Log) -> None:
        self._keys = {key.public_data for key in keys}
        self._process, self._log = process, log
        self._user, self._peer, self._key = "", "", ""
        self._refused = False

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        address, port = conn.get_extra_info("peername")[:2]
        self._peer = f"{address} port {port}"
        _say(f"Connection from {self._peer}")
        validate = conn.validate_public_key

        async def validate_public_key(
            username: str, key_data: bytes, msg: bytes, signature: bytes
        ) -> bool:
            # asyncssh does not tell its server that a known key came with a wrong signature.
            self._refused = False
            valid = bool(await validate(username, key_data, msg, signature))
            if msg and not valid and not self._refused:
                self._failed(username)
            return valid

        conn.validate_public_key = validate_public_key

    def _failed(self, username: str) -> None:
        self._refused = True
        _say(f"Failed publickey for {username} from {self._peer} ssh2: {self._key}")

    def begin_auth(self, username: str) -> bool:
        self._user = username
        return True

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        # Asked for the query without a signature too: like sshd, only a refusal is logged
        # then, and an accepted key when its signature was right (auth_completed).
        self._key = f"{key.get_algorithm()} {key.get_fingerprint()}"
        accepted = username == ACCOUNT and key.public_data in self._keys
        if not accepted:
            self._failed(username)
        return accepted

    def auth_completed(self) -> None:
        _say(f"Accepted publickey for {self._user} from {self._peer} ssh2: {self._key}")

    def session_requested(self) -> _Session:
        return _Session(self._process, self._log)

    def _forward(self, *what: object) -> bool:
        self._log(self._user, f"<forward {' '.join(map(str, what))}>", None)
        return False

    def connection_requested(
        self, dest_host: str, dest_port: int, orig_host: str, orig_port: int
    ) -> bool:
        return self._forward("to", dest_host, dest_port)

    def server_requested(self, listen_host: str, listen_port: int) -> bool:
        return self._forward("from", listen_host, listen_port)

    def unix_connection_requested(self, dest_path: str) -> bool:
        return self._forward("to", dest_path)

    def unix_server_requested(self, listen_path: str) -> bool:
        return self._forward("from", listen_path)

    def tun_requested(self, unit: int | None) -> bool:
        return self._forward("tun", unit)

    def tap_requested(self, unit: int | None) -> bool:
        return self._forward("tap", unit)


def _say(line: str) -> None:
    print(line, flush=True)  # noqa: T201


async def serve(
    answers: Path, host_key: Path, authorized_keys: Path, log: Path, address: str, port: int
) -> asyncssh.SSHAcceptor:
    states = load(answers)
    state_file = answers.with_name("state")
    keys = asyncssh.read_public_key_list(authorized_keys)

    def asked(user: str, what: str, terminal: str | None) -> None:
        now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        tty = "no" if terminal is None else "yes"  # "" is a terminal without a name
        text = what.replace("\r", "\\r").replace("\n", "\\n")
        with log.open("a", encoding="utf-8", newline="\n") as out:
            out.write(f"{now}\t{user}\ttty={tty}\t{text}\n")

    async def process(proc: asyncssh.SSHServerProcess[bytes]) -> None:
        command = "<shell>" if proc.command is None else proc.command
        asked(proc.get_extra_info("username"), command, proc.term_type)
        table: Mapping[str, Any] = states[state_file.read_text(encoding="ascii").strip()]
        answer = table.get(command)
        if answer is None:
            name = command.split()[0] if command.split() else ""
            proc.stderr.write(
                f"'{name}' is not recognized as an internal or external command,\r\n"
                "operable program or batch file.\r\n".encode()
            )
            proc.exit(1)
            return
        proc.stdout.write(answer["stdout"].encode("utf-8"))
        proc.stderr.write(answer.get("stderr", "").encode("utf-8"))
        proc.exit(answer["exit"])

    return await asyncssh.listen(
        address,
        port,
        server_factory=lambda: _Server(keys, process, asked),
        server_host_keys=[str(host_key)],
        server_version=VERSION,
        encoding=None,
        agent_forwarding=False,
        x11_forwarding=False,
    )


async def main(paths: list[str], address: str = "0.0.0.0", port: str = "22") -> None:  # noqa: S104
    answers, host_key, authorized_keys, log = map(Path, paths)
    async with await serve(answers, host_key, authorized_keys, log, address, int(port)):
        _say(f"{VERSION} (synthetic) listening on {address} port {port}")
        await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1:5], *sys.argv[5:7]))
