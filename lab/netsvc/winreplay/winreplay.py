"""SYNTHETIC Windows answers on port 445 for the lab (docs/lab-windows.md).

No Linux server answers smb-ms17-010's transaction as an unpatched Windows does, and
Samba's NTLM challenge carries no Windows version. This responder replays two recorded
conversations (conversations.json, made from the checks' recordings by
make_conversations.py) byte for byte:

* smb-ms17-010: the live Samba exchange with the transaction status set to
  0xC0000205 (STATUS_INSUFF_SERVER_RESOURCES, the unpatched answer);
* windows-version: the live Samba exchange with the NTLM Version field set to
  6.1.7601.

Every request must equal the recorded one. On the first byte that differs, or when
the client sends more than any conversation expects, the connection is closed, so the
responder answers Sussus's checks and nothing else (Nmap's own probes get a closed
connection). It sends nothing unprompted and keeps no state between connections.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import sys
from pathlib import Path

IDLE_SECONDS = 30.0
READ_SIZE = 4096


def load(path: Path) -> list[list[tuple[bytes, bytes]]]:
    """Each conversation as (request, answer) pairs."""
    conversations = []
    for item in json.loads(path.read_text(encoding="utf-8"))["conversations"]:
        conversations.append(
            [(base64.b64decode(s["request"]), base64.b64decode(s["answer"])) for s in item["steps"]]
        )
    return conversations


class Replay:
    """The conversations a connection can still be in, and how far it got."""

    def __init__(self, conversations: list[list[tuple[bytes, bytes]]]) -> None:
        self._alive = list(conversations)
        self._step = 0
        self._buffer = b""

    def feed(self, data: bytes) -> list[bytes] | None:
        """The answers to send for ``data``, or None when the connection must close."""
        self._buffer += data
        answers: list[bytes] = []
        while self._buffer:
            still = []
            complete = []
            for conversation in self._alive:
                if self._step >= len(conversation):
                    continue
                request = conversation[self._step][0]
                if request.startswith(self._buffer):
                    still.append(conversation)
                    if len(self._buffer) == len(request):
                        complete.append(conversation)
                elif self._buffer.startswith(request):
                    still.append(conversation)
                    complete.append(conversation)
            if not still:
                return None
            self._alive = still
            if not complete:
                break  # a request is still arriving
            request, answer = complete[0][self._step]
            if any(c[self._step][1] != answer for c in complete):
                return None  # the recordings disagree: never guess
            self._alive = complete
            self._buffer = self._buffer[len(request) :]
            self._step += 1
            answers.append(answer)
        return answers


async def serve(conversations: list[list[tuple[bytes, bytes]]],
                reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:  # fmt: skip
    replay = Replay(conversations)
    try:
        while True:
            try:
                data = await asyncio.wait_for(reader.read(READ_SIZE), IDLE_SECONDS)
            except TimeoutError:
                return
            if not data:
                return
            answers = replay.feed(data)
            if answers is None:
                return
            for answer in answers:
                writer.write(answer)
            await writer.drain()
    except (ConnectionError, OSError):
        return
    finally:
        writer.close()


async def main() -> None:
    path = Path(os.environ.get("CONVERSATIONS", Path(__file__).with_name("conversations.json")))
    conversations = load(path)
    port = int(os.environ.get("PORT", "445"))
    server = await asyncio.start_server(
        lambda r, w: serve(conversations, r, w),
        host=os.environ.get("HOST", "0.0.0.0"),  # noqa: S104 (a lab container)
        port=port,
    )
    note = f"winreplay: {len(conversations)} conversation(s) on port {port}"
    print(note, file=sys.stderr)  # noqa: T201
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
