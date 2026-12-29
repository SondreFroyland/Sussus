"""Service identification from what a server says first.

The connect scanner has no probe database, so it can only recognise services
that introduce themselves: a greeting sent on connect, or the ``Server``
header of an HTTP response. Everything here is a pure function of bytes that
the target chose to send, which makes those bytes hostile input:

* input is cut to a fixed length before anything looks at it,
* every regular expression is a literal prefix followed by character classes
  with bounded repetition (no nested or overlapping quantifiers), so matching
  time is linear in the already capped input,
* text copied out of a banner is restricted to a small character set and a
  short length.

A product or version is only reported when the banner literally states it
(the MySQL handshake carries no product name; see ``_MYSQL_BUILD_WORDS`` for
when it is still called MySQL). When nothing is recognised the result falls
back to the conventional name for the port number, marked as such and with
low confidence.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Final, Literal

from sussus.discovery.models import MAX_BANNER_CHARS
from sussus.discovery.ports import PORT_NAMES

# Bytes of a greeting / of an HTTP response head that are ever examined.
MAX_IDENTIFY_BYTES: Final = 2048
MAX_HTTP_HEAD_BYTES: Final = 8192
_MAX_HEADER_LINES: Final = 100
_MAX_TEXT_CHARS: Final = 512
_MAX_EXTRA_CHARS: Final = 120
_LINE_BREAK: Final = " | "

# Protocol and product both stated by the server.
CONFIDENCE_PRODUCT: Final = 8
# The greeting is unmistakably this protocol; no product named.
CONFIDENCE_PROTOCOL: Final = 7
# The greeting fits the protocol conventionally used on this port.
CONFIDENCE_WEAK: Final = 5
# Nothing but the port number.
CONFIDENCE_TABLE: Final = 3

# A version token: starts with a digit, then a bounded run of characters
# that real version strings use. Deliberately excludes "/", ";", ")" and
# whitespace so that the token ends where the version ends.
_VERSION: Final = r"\d[0-9A-Za-z._+~-]{0,39}"
_DOTTED: Final = re.compile(r"\d{1,5}(?:\.\d{1,5}){1,3}")

# Everything outside printable ASCII becomes a space before text matching.
_TO_PRINTABLE: Final = bytes(b if 0x20 <= b <= 0x7E else 0x20 for b in range(256))


@dataclass(frozen=True, slots=True)
class Identified:
    """What could be told about one open port."""

    name: str = ""
    product: str = ""
    version: str = ""
    os_hint: str = ""
    extra_info: str = ""
    detection: Literal["banner", "table"] = "table"
    confidence: int = 0


def sanitize_banner(raw: bytes) -> str:
    """Turn banner bytes into short, single-line, printable text.

    Undecodable bytes become U+FFFD. Control and format characters (including
    terminal escapes and bidirectional overrides, which could otherwise
    rewrite how a report line is displayed) are dropped, and all whitespace is
    collapsed to single spaces.
    """
    # A UTF-8 character is at most four bytes, so this is enough input to
    # fill the output and the work stays bounded for any banner size.
    text = raw[: MAX_BANNER_CHARS * 4].decode("utf-8", errors="replace")
    kept: list[str] = []
    for char in text:
        if char.isspace():
            kept.append(" ")
        elif unicodedata.category(char)[0] != "C":
            kept.append(char)
    return " ".join("".join(kept).split())[:MAX_BANNER_CHARS].rstrip()


def _flatten(raw: bytes, limit: int = _MAX_TEXT_CHARS) -> str:
    """Printable-ASCII view of ``raw`` with whitespace collapsed, for matching."""
    return " ".join(raw[: limit * 2].translate(_TO_PRINTABLE).decode("ascii").split())[:limit]


def _first_line(raw: bytes) -> str:
    return _flatten(raw.split(b"\n", 1)[0])


def _greeting_lines(raw: bytes, limit: int = _MAX_TEXT_CHARS) -> str:
    """Like ``_flatten``, but every line break stays visible as ``" | "``.

    A multi-line greeting ("220-Welcome to ProFTPD", "220 Service ready")
    must not read as one sentence: joined with plain spaces, the reply code
    of the next line would sit exactly where a product's version is expected.
    The separator cannot be part of a version token or a parenthesised
    comment directly after a product name, so no match crosses a line.
    """
    # The cut comes first, so the number of lines is bounded with it.
    capped = raw[: limit * 2].replace(b"\r", b"\n")
    lines = (_flatten(line, limit) for line in capped.split(b"\n"))
    return _LINE_BREAK.join(line for line in lines if line)[:limit]


def _clean_version(text: str | None) -> str:
    # A sentence-ending full stop or a dangling separator is not part of the
    # version ("Exim 4.96." or "1.2.3-").
    return (text or "").rstrip(".-+~_")


# --- distribution hints -----------------------------------------------------
#
# A distribution name in a banner means the package is maintained by that
# distribution, so security fixes may have been back-ported without changing
# the upstream version number. The matcher uses the hint to add that caveat.

_COMMENT_HINTS: Final = {
    "debian": "Debian",
    "debian/gnu": "Debian",
    "debian gnu/linux": "Debian",
    "ubuntu": "Ubuntu",
    "raspbian": "Raspbian",
    "centos": "CentOS",
    "centos stream": "CentOS",
    "red hat": "Red Hat",
    "redhat": "Red Hat",
    "rhel": "Red Hat",
    "red hat enterprise linux": "Red Hat",
    "fedora": "Fedora",
    "almalinux": "AlmaLinux",
    "rocky": "Rocky Linux",
    "rocky linux": "Rocky Linux",
    "oracle linux": "Oracle Linux",
    "oracle linux server": "Oracle Linux",
    "amazon": "Amazon Linux",
    "amazon linux": "Amazon Linux",
    "suse": "SUSE",
    "linux/suse": "SUSE",
    "opensuse": "SUSE",
    "alpine": "Alpine",
    "gentoo": "Gentoo",
    "freebsd": "FreeBSD",
    "openbsd": "OpenBSD",
    "netbsd": "NetBSD",
    "win32": "Windows",
    "win64": "Windows",
    "windows": "Windows",
}

# Markers inside a package version such as "8.0.36-0ubuntu0.22.04.1" or
# "10.11.6-MariaDB-0+deb12u1". Order matters: Ubuntu packages may also carry
# a "deb" marker inherited from Debian.
_PACKAGE_HINTS: Final = (
    ("ubuntu", "Ubuntu"),
    ("raspbian", "Raspbian"),
    ("+rpi", "Raspbian"),
    ("debian", "Debian"),
    ("+deb", "Debian"),
    ("~deb", "Debian"),
    ("~bpo", "Debian"),
    (".el", "Red Hat"),
    ("centos", "CentOS"),
    (".fc", "Fedora"),
    (".amzn", "Amazon Linux"),
    ("suse", "SUSE"),
)


def _hint_from_comment(comment: str | None) -> str:
    """Distribution named by a whole parenthesised comment such as "(Debian)"."""
    if not comment:
        return ""
    return _COMMENT_HINTS.get(" ".join(comment.lower().split()), "")


def _hint_from_package_version(text: str) -> str:
    lowered = text.lower()
    for marker, hint in _PACKAGE_HINTS:
        if marker in lowered:
            return hint
    return ""


def _from_table(port: int) -> Identified:
    name = PORT_NAMES.get(port, "")
    return Identified(name=name, detection="table", confidence=CONFIDENCE_TABLE if name else 0)


def _banner(
    name: str,
    *,
    product: str = "",
    version: str = "",
    os_hint: str = "",
    extra_info: str = "",
    confidence: int | None = None,
) -> Identified:
    if confidence is None:
        confidence = CONFIDENCE_PRODUCT if product else CONFIDENCE_PROTOCOL
    return Identified(
        name=name,
        product=product,
        version=version,
        os_hint=os_hint,
        extra_info=extra_info[:_MAX_EXTRA_CHARS],
        detection="banner",
        confidence=confidence,
    )


# --- SSH ---------------------------------------------------------------------

# RFC 4253 section 4.2: "SSH-protoversion-softwareversion SP comments".
_SSH: Final = re.compile(r"SSH-(\d\.\d{1,2})-(\S{1,128})(?: (.{0,256}))?")
_OPENSSH: Final = re.compile(r"OpenSSH_(for_Windows_)?(\d[0-9A-Za-z.]{0,19})")
_DROPBEAR: Final = re.compile(r"dropbear(?:_(" + _VERSION + r"))?")
_LIBSSH: Final = re.compile(r"(libssh2?)[_-](" + _VERSION + r")")
_SSH_COMMENT_DISTRO: Final = re.compile(r"([A-Za-z]{1,16})(?:-|$)")


def _ssh(raw: bytes) -> Identified | None:
    if not raw.startswith(b"SSH-"):
        return None
    match = _SSH.fullmatch(_first_line(raw))
    if match is None:
        return None
    protocol, software, comment = match.group(1), match.group(2), match.group(3) or ""
    extra = f"protocol {protocol}"
    os_hint = ""
    # Debian-family builds put the package revision in the comment field:
    # "OpenSSH_9.2p1 Debian-2+deb12u3", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6".
    distro = _SSH_COMMENT_DISTRO.match(comment)
    if distro is not None:
        os_hint = _hint_from_comment(distro.group(1))

    openssh = _OPENSSH.match(software)
    if openssh is not None:
        product = "OpenSSH"
        if openssh.group(1):
            # Windows' own server has its own fixes under one version number (9.5 since
            # October 2024), so it is not matched against the OpenSSH project's versions:
            # no CPE belongs to this product name (matching/windows_openssh.py).
            os_hint, product = "Windows", "OpenSSH for Windows"
        return _banner(
            "ssh",
            product=product,
            version=_clean_version(openssh.group(2)),
            os_hint=os_hint,
            extra_info=extra,
        )
    dropbear = _DROPBEAR.match(software)
    if dropbear is not None:
        return _banner(
            "ssh",
            product="Dropbear sshd",
            version=_clean_version(dropbear.group(1)),
            os_hint=os_hint,
            extra_info=extra,
        )
    libssh = _LIBSSH.match(software)
    if libssh is not None:
        return _banner(
            "ssh",
            product=libssh.group(1),
            version=_clean_version(libssh.group(2)),
            os_hint=os_hint,
            extra_info=extra,
        )
    # An SSH server we have no name for: the protocol is certain, the
    # product is not guessed. The raw banner is kept by the caller.
    return _banner("ssh", os_hint=os_hint, extra_info=extra)


# --- MySQL / MariaDB ---------------------------------------------------------

_MYSQL_VERSION_TEXT: Final = re.compile(r"\d[0-9A-Za-z._+~:-]{0,62}")
_MYSQL_PROTOCOL_10: Final = 0x0A
_MYSQL_ERROR: Final = 0xFF
# 1129: host blocked after too many connection errors. 1130: host not allowed.
_MYSQL_REFUSAL_CODES: Final = frozenset({1129, 1130})
# MariaDB prefixes its real version with "5.5.5-" so that old replication
# clients accept it.
_MARIADB_COMPAT_PREFIX: Final = "5.5.5-"
# The handshake never says "MySQL": every server that speaks the protocol
# sends one, and the compatible ones (TiDB, Vitess, ...) put their own name
# after a MySQL version number they merely claim compatibility with
# ("8.0.11-TiDB-v7.5.1"). So the product is only called MySQL when every word
# after the number is one that MySQL's own builds or a distribution's MySQL
# package put there ("5.7.44-log", "8.0.36-0ubuntu0.22.04.1",
# "5.7.44-ndb-7.6.28-cluster-gpl"). An unknown word means "not ours to name".
# A bare revision ("8.0.35-27", as Percona Server sends) carries no name and
# cannot be told apart from MySQL here.
_MYSQL_BUILD_WORDS: Final = frozenset(
    {
        # build flavours and editions
        "log",
        "debug",
        "embedded",
        "valgrind",
        "asan",
        "community",
        "commercial",
        "enterprise",
        "advanced",
        "standard",
        "classic",
        "max",
        "pro",
        "gpl",
        "nt",
        "cluster",
        "ndb",
        # pre-release markers
        "alpha",
        "beta",
        "rc",
        "dmr",
        "m",
        # distribution package revisions ("-0ubuntu0.22.04.1", "-0+deb12u1")
        "ubuntu",
        "debian",
        "deb",
        "u",
        "bpo",
        "esm",
        "raspbian",
        "rpi",
        "el",
        "fc",
        "amzn",
        "centos",
        "suse",
    }
)
_WORD: Final = re.compile(r"[A-Za-z]+")


def _mysql(raw: bytes) -> Identified | None:
    # Packet header: 3-byte little-endian payload length, 1-byte sequence id
    # (0 for the first packet). Then the payload.
    if len(raw) < 7 or raw[3] != 0:
        return None
    declared = int.from_bytes(raw[0:3], "little")
    if not 3 <= declared <= 4096:
        return None

    if raw[4] == _MYSQL_ERROR:
        code = int.from_bytes(raw[5:7], "little")
        message = _flatten(raw[7:])
        if code not in _MYSQL_REFUSAL_CODES:
            return None
        if "MariaDB" in message:
            product = "MariaDB"
        elif "MySQL" in message:
            product = "MySQL"
        else:
            return None
        return _banner("mysql", product=product, extra_info=f"refuses this client (error {code})")

    if raw[4] != _MYSQL_PROTOCOL_10:
        return None
    end = raw.find(b"\x00", 5, 5 + 64)
    if end <= 5:
        return None
    text = raw[5:end].decode("latin-1")
    if _MYSQL_VERSION_TEXT.fullmatch(text) is None:
        return None

    if "mariadb" in text.lower():
        product = "MariaDB"
        numeric = _DOTTED.match(text.removeprefix(_MARIADB_COMPAT_PREFIX))
    else:
        product = "MySQL"
        numeric = _DOTTED.match(text)
        suffix = text[numeric.end() :] if numeric is not None else text
        if numeric is None or not _MYSQL_BUILD_WORDS.issuperset(_WORD.findall(suffix.lower())):
            # The protocol is certain; whose server it is, and which version
            # of it, is not. The full string stays visible for the operator.
            return _banner("mysql", extra_info=f"protocol 10; version string {text}")
    version = numeric.group(0) if numeric is not None else ""
    extra = "protocol 10" if text == version else f"protocol 10; version string {text}"
    return _banner(
        "mysql",
        product=product,
        version=version,
        os_hint=_hint_from_package_version(text),
        extra_info=extra,
    )


# --- VNC, rsync, Telnet -------------------------------------------------------

_RFB: Final = re.compile(rb"RFB (\d{3})\.(\d{3})\n")
_RSYNCD: Final = re.compile(rb"@RSYNCD: (\d{1,3})(?:\.(\d{1,3}))?[ \r\n]")
_TELNET_IAC: Final = 0xFF
# WILL, WONT, DO, DONT: the option negotiation a Telnet server opens with.
_TELNET_NEGOTIATION: Final = frozenset({0xFB, 0xFC, 0xFD, 0xFE})


def _vnc(raw: bytes) -> Identified | None:
    match = _RFB.match(raw)
    if match is None:
        return None
    return _banner("vnc", extra_info=f"protocol {int(match.group(1))}.{int(match.group(2))}")


def _rsync(raw: bytes) -> Identified | None:
    match = _RSYNCD.match(raw)
    if match is None:
        return None
    minor = match.group(2)
    protocol = match.group(1).decode("ascii") + ("." + minor.decode("ascii") if minor else "")
    return _banner("rsync", extra_info=f"protocol {protocol}")


def _telnet(raw: bytes) -> Identified | None:
    if len(raw) < 3 or raw[0] != _TELNET_IAC or raw[1] not in _TELNET_NEGOTIATION:
        return None
    return _banner("telnet")


# --- FTP and SMTP (both greet with reply code 220) -----------------------------

_PAREN: Final = re.compile(r"\(([^()]{1,60})\)")

_POSTFIX: Final = re.compile(r"\bE?SMTP Postfix\b(?: \(([^()]{1,40})\))?")
_EXIM: Final = re.compile(r"\bExim\b(?: (" + _VERSION + r"))?")
_SENDMAIL: Final = re.compile(r"\bSendmail\b(?: (" + _VERSION + r"))?")
_MS_SMTP_VERSION: Final = re.compile(r"\bVersion: (" + _VERSION + r")")

_VSFTPD: Final = re.compile(r"\(vsFTPd (" + _VERSION + r")\)")
_PROFTPD: Final = re.compile(r"\bProFTPD\b(?: (" + _VERSION + r"))?")
_FILEZILLA: Final = re.compile(r"\bFileZilla Server\b(?: version)?(?: (" + _VERSION + r"))?")
_MS_FTP: Final = re.compile(r"\bMicrosoft FTP Service\b(?: \(Version (" + _VERSION + r")\))?")

_SMTP_WORDS: Final = frozenset({"SMTP", "ESMTP"})
_FTP_WORDS: Final = frozenset({"FTP", "FTPD"})
# Table names whose port convention decides an otherwise anonymous 220.
_NAME_FOR_220: Final = {"ftp": "ftp", "smtp": "smtp", "submission": "smtp"}


def _first_comment_hint(text: str) -> str:
    for comment in _PAREN.findall(text):
        hint = _hint_from_comment(comment)
        if hint:
            return hint
    return ""


def _smtp(text: str) -> Identified:
    postfix = _POSTFIX.search(text)
    if postfix is not None:
        comment = postfix.group(1) or ""
        # The parenthesis is the distribution by default, but an operator
        # can configure it to show the version instead.
        version = comment if _DOTTED.fullmatch(comment) else ""
        return _banner(
            "smtp",
            product="Postfix smtpd",
            version=version,
            os_hint=_hint_from_comment(comment),
        )
    if "Microsoft ESMTP MAIL Service" in text:
        ms_version = _MS_SMTP_VERSION.search(text)
        return _banner(
            "smtp",
            product="Microsoft ESMTP",
            version=_clean_version(ms_version.group(1)) if ms_version else "",
            os_hint="Windows",
        )
    exim = _EXIM.search(text)
    if exim is not None:
        return _banner("smtp", product="Exim smtpd", version=_clean_version(exim.group(1)))
    sendmail = _SENDMAIL.search(text)
    if sendmail is not None:
        return _banner("smtp", product="Sendmail", version=_clean_version(sendmail.group(1)))
    return _banner("smtp")


def _ftp_product(text: str) -> Identified | None:
    vsftpd = _VSFTPD.search(text)
    if vsftpd is not None:
        return _banner("ftp", product="vsftpd", version=_clean_version(vsftpd.group(1)))
    proftpd = _PROFTPD.search(text)
    if proftpd is not None:
        return _banner(
            "ftp",
            product="ProFTPD",
            version=_clean_version(proftpd.group(1)),
            os_hint=_first_comment_hint(text),
        )
    if "Pure-FTPd" in text:
        return _banner("ftp", product="Pure-FTPd")
    filezilla = _FILEZILLA.search(text)
    if filezilla is not None:
        return _banner("ftp", product="FileZilla ftpd", version=_clean_version(filezilla.group(1)))
    ms_ftp = _MS_FTP.search(text)
    if ms_ftp is not None:
        return _banner(
            "ftp",
            product="Microsoft ftpd",
            version=_clean_version(ms_ftp.group(1)),
            os_hint="Windows",
        )
    return None


def _greeting_220(port: int, raw: bytes) -> Identified | None:
    text = _greeting_lines(raw)
    if not text.startswith("220") or (len(text) > 3 and text[3] not in " -"):
        return None
    # Whole words only: "ftp.example.com ESMTP Postfix" is a mail server whose
    # host name happens to contain "ftp".
    words = {word.strip("()[]<>.,;:!").upper() for word in text.split()}
    if words & _SMTP_WORDS:
        return _smtp(text)
    product = _ftp_product(text)
    if product is not None:
        return product
    if words & _FTP_WORDS:
        return _banner("ftp")
    # A bare "220 ready": FTP and SMTP both start like this, so only the
    # port convention can break the tie, and the confidence says so.
    by_port = _NAME_FOR_220.get(PORT_NAMES.get(port, ""))
    if by_port is not None:
        return _banner(by_port, confidence=CONFIDENCE_WEAK)
    return None


# --- POP3 and IMAP -------------------------------------------------------------

_DOVECOT: Final = re.compile(r"\bDovecot\b(?: \(([^()]{1,40})\))?")
_IMAP_GREETINGS: Final = ("* OK", "* PREAUTH", "* BYE")


def _mailbox(raw: bytes) -> Identified | None:
    text = _greeting_lines(raw)
    if text.startswith("+OK"):
        name = "pop3"
    elif text.startswith(_IMAP_GREETINGS):
        name = "imap"
    else:
        return None
    dovecot = _DOVECOT.search(text)
    if dovecot is not None:
        return _banner(name, product="Dovecot", os_hint=_hint_from_comment(dovecot.group(1)))
    return _banner(name)


# --- HTTP ------------------------------------------------------------------------

_HTTP_STATUS: Final = re.compile(rb"HTTP/\d\.\d \d{3}(?:[ \r\n]|$)")
# "Name", "Name/1.2.3", "Name/1.2.3 (Comment)", "Name(1.2.3)".
_SERVER: Final = re.compile(
    r"([A-Za-z][A-Za-z0-9_.-]{0,40})(?:/(" + _VERSION + r"))?(?: ?\(([^()]{1,60})\))?"
)
_TOMCAT: Final = re.compile(r"Tomcat(?:/(" + _VERSION + r"))?")

# Server tokens (lower case) -> the product spelling Nmap uses, which is what
# sussus.discovery.cpe looks up. Tokens not listed are reported as sent.
_SERVER_PRODUCTS: Final = {
    "apache": "Apache httpd",
    "nginx": "nginx",
    "microsoft-iis": "Microsoft IIS httpd",
    "lighttpd": "lighttpd",
    # The version after "Apache-Coyote/" is the connector's, not Tomcat's, so
    # this must not be reported as "Apache Tomcat 1.1".
    "apache-coyote": "Apache Tomcat/Coyote JSP engine",
    "microsoft-httpapi": "Microsoft HTTPAPI httpd",
}
_WINDOWS_ONLY_SERVERS: Final = frozenset({"microsoft-iis", "microsoft-httpapi"})


def _server_header(head: bytes) -> str | None:
    """The value of the first ``Server`` header, as printable ASCII."""
    lines = head.split(b"\n", _MAX_HEADER_LINES + 1)[1 : _MAX_HEADER_LINES + 1]
    for line in lines:
        if not line.strip():
            return None  # end of the header block
        name, separator, value = line.partition(b":")
        if separator and name.strip().lower() == b"server":
            return _flatten(value)
    return None


def _http(head: bytes) -> Identified | None:
    if _HTTP_STATUS.match(head) is None:
        return None
    value = _server_header(head)
    if not value:
        return _banner("http")
    match = _SERVER.match(value)
    if match is None:
        # A Server header we cannot take apart is still shown, as is.
        return _banner("http", extra_info=f"Server: {value}")

    token = match.group(1)
    version = _clean_version(match.group(2))
    comment = match.group(3) or ""
    rest = value[match.end() :].strip()
    key = token.lower()
    name = "http"
    product = _SERVER_PRODUCTS.get(key, token)
    os_hint = "Windows" if key in _WINDOWS_ONLY_SERVERS else _hint_from_comment(comment)

    if key == "apache" and not version:
        # "Apache Tomcat/9.0.80" is Tomcat, not the Apache HTTP server.
        tomcat = _TOMCAT.match(rest)
        if tomcat is not None:
            product = "Apache Tomcat"
            version = _clean_version(tomcat.group(1))
            rest = rest[tomcat.end() :].strip()
        elif not comment and rest[:1].isalpha():
            # "Apache TomEE", "Apache Jserv 1.1": some other product of the
            # Apache foundation. The HTTP server calls itself "Apache" or
            # "Apache/x.y", so this is shown as sent and not given its CPE.
            return _banner("http", extra_info=f"Server: {value}")
    if key == "docker":
        # The Docker Engine API announces itself in the Server header.
        name, product = "docker", "Docker"
    if comment and not version and _DOTTED.match(comment) is not None:
        # "Jetty(9.4.51.v20230217)" keeps its version in the parenthesis.
        version = _clean_version(re.sub(r"[^0-9A-Za-z._+~-]", "", comment)[:40])
        comment = ""

    extra_parts: list[str] = []
    if comment and not os_hint:
        extra_parts.append(f"({comment})")
    if rest:
        extra_parts.append(rest)
    return _banner(
        name, product=product, version=version, os_hint=os_hint, extra_info=" ".join(extra_parts)
    )


# --- plain HTTP sent to a TLS port -------------------------------------------------
#
# Some HTTPS servers answer a plain-HTTP request on their TLS port with an HTTP
# error instead of a TLS alert. The texts below were copied from the servers'
# source code on 2026-12-04, not written from memory:
#
# * Go net/http, src/net/http/server.go (conn.serve): when the first five bytes
#   look like HTTP ("HEAD " does, see tlsRecordHeaderLooksLikeHTTP) it writes
#   "HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS
#   server.\n" and closes, whatever the method. The body is always there.
# * Apache httpd mod_ssl, modules/ssl/ssl_engine_kernel.c: the request is
#   replaced by a fake "GET / HTTP/1.0" (ssl_engine_io.c), so the 400 page is
#   sent with its body even for HEAD, and that page carries this reason.
# * nginx, src/http/ngx_http_special_response.c (ngx_http_error_497_page):
#   status 400 with this page. For HEAD the body is not sent (header_only, set
#   in ngx_http_header_filter_module.c), so the HEAD answer from nginx is a
#   bare 400; the phrase only shows up when a body does.
#
# A phrase is only believed after a 400 status line, and only in the bytes the
# scanner already read; nothing here asks the server for more.
_BAD_REQUEST: Final = re.compile(rb"HTTP/\d\.\d 400(?:[ \r\n]|$)")
_TLS_REFUSALS: Final[tuple[tuple[bytes, str], ...]] = (
    (b"Client sent an HTTP request to an HTTPS server.", "Go net/http"),
    (b"The plain HTTP request was sent to HTTPS port", "nginx"),
    (b"You're speaking plain HTTP to an SSL-enabled server port.", "Apache httpd mod_ssl"),
)


def is_bad_request(head: bytes | bytearray) -> bool:
    """Whether an HTTP answer has status 400."""
    return _BAD_REQUEST.match(head[:MAX_HTTP_HEAD_BYTES]) is not None


def plain_http_refusal(head: bytes) -> str | None:
    """The server family whose "this port wants TLS" answer ``head`` is, if any.

    ``head`` is a server's answer to plain HTTP. A match means the server said,
    in words its source code uses for exactly this case, that it expected TLS.
    """
    capped = head[:MAX_HTTP_HEAD_BYTES]
    if _BAD_REQUEST.match(capped) is None:
        return None
    for phrase, server in _TLS_REFUSALS:
        if phrase in capped:
            return server
    return None


def http_summary(head: bytes) -> str:
    """Status line and ``Server`` header of a response, as banner text.

    Other headers are left out on purpose: cookies and similar values do not
    identify the service and should not end up in a report.
    """
    capped = head[:MAX_HTTP_HEAD_BYTES]
    status_line = capped.split(b"\n", 1)[0]
    if _HTTP_STATUS.match(capped) is None:
        return sanitize_banner(capped)
    server = _server_header(capped)
    suffix = f" Server: {server}" if server else ""
    return sanitize_banner(status_line + suffix.encode("ascii"))


# --- entry point -------------------------------------------------------------------


def identify(port: int, banner: bytes, http_head: bytes | None) -> Identified:
    """Identify the service on ``port`` from what it sent.

    ``banner`` is what the server sent unprompted (may be empty);
    ``http_head`` is the start of its answer to a ``HEAD /`` request, when one
    was sent. A recognised greeting always wins over the port number.
    """
    if banner:
        found = _from_greeting(port, banner)
        if found is not None:
            return found
    if http_head:
        # A slow non-HTTP server may only get its greeting out after the
        # request was sent. What came back is then that greeting, and calling
        # the port "http" from the table would contradict the recorded banner.
        found = _http(http_head[:MAX_HTTP_HEAD_BYTES]) or _from_greeting(port, http_head)
        if found is not None:
            return found
    return _from_table(port)


def _from_greeting(port: int, raw: bytes) -> Identified | None:
    greeting = raw[:MAX_IDENTIFY_BYTES]
    return (
        _ssh(greeting)
        or _mysql(greeting)
        or _vnc(greeting)
        or _rsync(greeting)
        or _telnet(greeting)
        or _http(greeting)
        or _greeting_220(port, greeting)
        or _mailbox(greeting)
    )
