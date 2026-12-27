"""FTP server accepts the anonymous account.

Reads the 220 greeting, sends ``USER anonymous`` and, only when the server
asks for a password (331), ``PASS sussus@scan.invalid`` (RFC 1635: the
anonymous account takes an e-mail address; ``.invalid`` never resolves).
Then ``QUIT``. Never lists or downloads anything. Anonymous FTP is a
published account, not a guessed credential: the owner approved this check.

Only a refusal of the login itself (530 and other 5xx) means "no anonymous
account". A server that is full (421), that wants TLS before it talks about
accounts, or that stops answering has not said: ``NoResult``.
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
    Session,
    Severity,
    answers_in_tls,
)

USER = b"USER anonymous\r\n"
PASS = b"PASS sussus@scan.invalid\r\n"
QUIT = b"QUIT\r\n"
MAX_LINES = 200  # per reply
MAX_BUFFER = 16384
# Seconds per read. Greetings can wait for a reverse DNS lookup and failed
# logins for a PAM delay, so those reads wait longer.
GREETING_WAIT, REPLY_WAIT, LOGIN_WAIT = 10.0, 5.0, 8.0
_LINE = re.compile(rb"^([1-5][0-9]{2})([ -])(.*)$")
# "534 Policy requires SSL.", "503 Use AUTH first.", "530 Anonymous sessions must use
# encryption.": asked in clear text, the server says nothing about the account itself.
# vsftpd's "530 Non-anonymous sessions must use encryption." does: "anonymous" is treated
# as any other user there.
_WANTS_TLS = re.compile(
    r"(?<!non-anonymous sessions must use )\b(?:tls|ssl|(?-i:AUTH)|encryption)\b", re.I
)
# ProFTPD sends "530 Sorry, the maximum number of allowed clients (10) are already
# connected.": a refusal of the moment, not of the account.
_FULL = re.compile(r"\b(?:maximum|too many)\b", re.I)
# Some servers use 421 or 430 for a wrong password.
_WRONG = re.compile(r"\b(?:incorrect|invalid)\b", re.I)


def parse_reply(data: bytes) -> tuple[int, list[str], int] | bool | None:
    """One FTP reply (RFC 959 4.2) from the start of ``data``.

    Returns ``(code, lines, bytes used)`` when complete, ``True`` when more
    data is needed, ``None`` when this is not an FTP reply.
    """
    lines: list[str] = []
    pos = 0
    code: bytes | None = None
    while True:
        end = data.find(b"\n", pos)
        if end < 0:
            # Incomplete: wait for the rest, but not for an endless first line.
            return True if code is not None or len(data) - pos < 512 else None
        raw = data[pos:end].rstrip(b"\r")
        pos = end + 1
        match = _LINE.match(raw)
        if code is None:
            if match is None:
                return None
            code = match.group(1)
        lines.append(raw.decode("utf-8", "replace")[:200])
        if match is not None and match.group(1) == code and match.group(2) == b" ":
            return int(code), lines[:20], pos


async def read_reply(
    session: Session, buf: bytearray, wait: float = REPLY_WAIT
) -> tuple[int, list[str]] | None:
    """Read until ``buf`` holds one complete reply, and take it out of ``buf``.

    Bounded by bytes and lines, not by reads: a long multi-line reply may
    arrive one line per segment. Every read is parsed, the last one included.
    The engine's plugin timeout stops a server that sends one byte at a time.
    """
    while True:
        parsed = parse_reply(bytes(buf))
        if parsed is None:
            return None
        if isinstance(parsed, tuple):
            del buf[: parsed[2]]
            return parsed[0], parsed[1]
        if len(buf) >= MAX_BUFFER or buf.count(b"\n") >= MAX_LINES:
            return None
        chunk = await session.read_until(b"\n", 4096, wait=wait)
        if not chunk:
            return None
        buf += chunk


def shown(reply: tuple[int, list[str]]) -> str:
    return repr("".join(c for c in reply[1][-1] if c.isprintable())[:80])


class FtpAnonymous(Plugin):
    meta = PluginMeta(
        id="ftp-anonymous",
        name="FTP server allows anonymous login",
        category="service",
        severity=Severity.MEDIUM,
        # Anyone can log in and read what the anonymous root exposes. Write
        # access is not tested, so integrity and availability are not claimed.
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        cwe=("CWE-284",),
        description=(
            "The FTP server accepts the 'anonymous' account, so anyone who can reach it can log "
            "in without a password of their own and read the files it exposes. Anonymous areas "
            "often hold more than intended, and a writable one can be abused to store or "
            "distribute files. FTP also sends everything, credentials included, in clear text."
        ),
        remediation=(
            "Disable anonymous login unless the server is meant to publish files to everyone "
            "(vsftpd: anonymous_enable=NO). If it is, keep the anonymous root read-only and "
            "limited to public files, and prefer HTTPS or SFTP for anything else."
        ),
        references=(
            "https://www.rfc-editor.org/rfc/rfc1635",
            "https://www.rfc-editor.org/rfc/rfc2577",
            "https://www.rfc-editor.org/rfc/rfc959",
        ),
        applies_to=AppliesTo(services=("ftp",), ports=(21,)),
        translations={
            "nb": LocalizedText(
                name="FTP-server tillater anonym pålogging",
                description=(
                    "FTP-serveren godtar kontoen 'anonymous', slik at alle som kan nå den, kan "
                    "logge inn uten et eget passord og lese filene den gjør tilgjengelige. Anonyme "
                    "områder inneholder ofte mer enn tiltenkt, og et skrivbart område kan "
                    "misbrukes til å lagre eller spre filer. FTP sender dessuten alt i klartekst, "
                    "også påloggingsinformasjon."
                ),
                remediation=(
                    "Slå av anonym pålogging med mindre serveren skal publisere filer til alle "
                    "(vsftpd: anonymous_enable=NO). Hvis den skal det, hold den anonyme "
                    "rotkatalogen skrivebeskyttet og begrenset til offentlige filer, og bruk "
                    "heller HTTPS eller SFTP til alt annet."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        buf = bytearray()
        sent = ["USER anonymous"]
        async with ctx.tcp() as session:
            greeting = await read_reply(session, buf, GREETING_WAIT)
            if greeting is None:
                if not buf or parse_reply(bytes(buf)) is True or answers_in_tls(bytes(buf)):
                    return self.no_answer(ctx.service, "no complete FTP greeting")
                return []  # not an FTP server
            if greeting[0] != 220:
                return self.no_answer(ctx.service, f"no service: greeted with {shown(greeting)}")
            await session.send(USER)
            reply = await read_reply(session, buf)
            if reply is not None and reply[0] in (331, 332):
                await session.send(PASS)
                sent.append("PASS sussus@scan.invalid")
                reply = await read_reply(session, buf, LOGIN_WAIT)
            try:
                await session.send(QUIT)
                late = await read_reply(session, buf)
            except OSError:
                late = None  # the server left first
        if reply is None and late is not None and late[0] != 221:
            reply = late  # a slow login reply, ahead of the goodbye
        if reply is None:
            return self.no_answer(ctx.service, f"no answer after {sent[-1]}")
        if reply[0] != 230:
            text = " ".join(reply[1])
            refused = 500 <= reply[0] <= 599 or (reply[0] in (421, 430) and _WRONG.search(text))
            if refused and not _WANTS_TLS.search(text) and not _FULL.search(text):
                return []  # the anonymous login was refused
            return self.no_answer(ctx.service, f"{sent[0]} was answered with {shown(reply)}")
        excerpt = "\n".join(greeting[1][:5] + reply[1][:10])
        return [
            Observation(
                summary=(
                    f"The FTP server logged in the anonymous account ({' / '.join(sent)} "
                    "answered 230). No files were listed or read."
                ),
                excerpt=excerpt,
                request=" / ".join([*sent, "QUIT"]),
                confidence=Confidence.CONFIRMED,
            )
        ]


PLUGIN = FtpAnonymous()
