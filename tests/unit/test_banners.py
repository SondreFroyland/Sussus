"""Banner identification: real protocol greetings in, cautious claims out.

The byte strings are greetings as the named servers send them. Nothing here
touches the network.
"""

from __future__ import annotations

import time

import pytest

from sussus.discovery.banners import (
    CONFIDENCE_PRODUCT,
    CONFIDENCE_PROTOCOL,
    CONFIDENCE_TABLE,
    CONFIDENCE_WEAK,
    Identified,
    http_summary,
    identify,
    is_bad_request,
    plain_http_refusal,
    sanitize_banner,
)
from sussus.discovery.cpe import lookup_product
from sussus.discovery.models import MAX_BANNER_CHARS
from sussus.discovery.ports import (
    COMMON_TCP_PORTS,
    NEVER_SEND_PORTS,
    PLAIN_HTTP_PORTS,
    PORT_NAMES,
    TLS_HTTP_PORTS,
    resolve_ports,
)
from sussus.scan.plan import parse_ports

# A port with no conventional name, so that any name must come from the banner.
UNNAMED_PORT = 47001


def mysql_handshake(version: bytes) -> bytes:
    """A protocol-10 initial handshake packet as MySQL and MariaDB send it."""
    payload = (
        b"\x0a"
        + version
        + b"\x00"
        + b"\x2a\x00\x00\x00"  # connection id
        + b"abcdefgh\x00"  # first part of the auth challenge
        + b"\xff\xf7\x21\x02\x00\xff\x81\x15"
        + b"\x00" * 10
        + b"ijklmnopqrst\x00"
        + b"mysql_native_password\x00"
    )
    return len(payload).to_bytes(3, "little") + b"\x00" + payload


def mysql_error(code: int, message: bytes) -> bytes:
    payload = b"\xff" + code.to_bytes(2, "little") + message
    return len(payload).to_bytes(3, "little") + b"\x00" + payload


def http_response(server: str | None, status: str = "200 OK") -> bytes:
    lines = [f"HTTP/1.1 {status}", "Date: Tue, 01 Dec 2026 10:00:00 GMT"]
    if server is not None:
        lines.append(f"Server: {server}")
    lines += ["Content-Type: text/html", "Set-Cookie: session=secret-value", "", ""]
    return "\r\n".join(lines).encode("latin-1")


class TestSanitizeBanner:
    def test_collapses_whitespace_and_line_breaks(self) -> None:
        assert sanitize_banner(b"220  mail.lab.test\r\n\tESMTP   ready \r\n") == (
            "220 mail.lab.test ESMTP ready"
        )

    def test_drops_control_characters_and_terminal_escapes(self) -> None:
        assert sanitize_banner(b"SSH\x00-2.0\x1b[31m-x\x07\x7f") == "SSH-2.0[31m-x"

    def test_drops_bidirectional_overrides(self) -> None:
        raw = "evil‮gnp.exe​".encode()
        assert sanitize_banner(raw) == "evilgnp.exe"

    def test_undecodable_bytes_do_not_raise(self) -> None:
        text = sanitize_banner(b"\xff\xfd\x18\xff\xfb\x01 login:")
        assert text.endswith("login:")
        assert "\x18" not in text

    def test_is_capped(self) -> None:
        assert len(sanitize_banner(b"A" * 100_000)) == MAX_BANNER_CHARS
        assert len(sanitize_banner("å".encode() * 100_000)) == MAX_BANNER_CHARS
        assert len(sanitize_banner(b"a b " * 100_000)) <= MAX_BANNER_CHARS

    def test_empty(self) -> None:
        assert sanitize_banner(b"") == ""
        assert sanitize_banner(b"\r\n\x00") == ""


class TestSsh:
    def test_openssh_on_debian(self) -> None:
        found = identify(22, b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n", None)
        assert found == Identified(
            name="ssh",
            product="OpenSSH",
            version="9.2p1",
            os_hint="Debian",
            extra_info="protocol 2.0",
            detection="banner",
            confidence=CONFIDENCE_PRODUCT,
        )

    def test_openssh_on_ubuntu(self) -> None:
        found = identify(22, b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n", None)
        assert (found.product, found.version, found.os_hint) == ("OpenSSH", "8.9p1", "Ubuntu")

    def test_openssh_without_comment_has_no_os_hint(self) -> None:
        found = identify(22, b"SSH-2.0-OpenSSH_9.6\r\n", None)
        assert (found.product, found.version, found.os_hint) == ("OpenSSH", "9.6", "")

    def test_openssh_for_windows(self) -> None:
        found = identify(22, b"SSH-2.0-OpenSSH_for_Windows_8.1\r\n", None)
        assert (found.product, found.version, found.os_hint) == (
            "OpenSSH for Windows",
            "8.1",
            "Windows",
        )

    def test_dropbear(self) -> None:
        found = identify(22, b"SSH-2.0-dropbear_2022.83\r\n", None)
        assert (found.name, found.product, found.version) == ("ssh", "Dropbear sshd", "2022.83")

    def test_old_protocol_version(self) -> None:
        found = identify(22, b"SSH-1.99-OpenSSH_4.3\n", None)
        assert found.extra_info == "protocol 1.99"
        assert found.version == "4.3"

    def test_unknown_ssh_software_is_not_given_a_product(self) -> None:
        found = identify(22, b"SSH-2.0-RomSShell_5.40\r\n", None)
        assert found.name == "ssh"
        assert found.product == ""
        assert found.version == ""
        assert found.detection == "banner"
        assert found.confidence == CONFIDENCE_PROTOCOL

    def test_ssh_on_an_unusual_port_is_still_ssh(self) -> None:
        assert identify(8080, b"SSH-2.0-OpenSSH_9.2p1\r\n", None).name == "ssh"


class TestFtp:
    @pytest.mark.parametrize(
        ("banner", "product", "version"),
        [
            (b"220 (vsFTPd 3.0.3)\r\n", "vsftpd", "3.0.3"),
            (b"220 ProFTPD 1.3.5e Server (Debian) [::ffff:10.20.0.7]\r\n", "ProFTPD", "1.3.5e"),
            (b"220 ProFTPD Server (ProFTPD Default Installation) [10.20.0.7]\r\n", "ProFTPD", ""),
            (
                b"220---------- Welcome to Pure-FTPd [privsep] [TLS] ----------\r\n"
                b"220-You are user number 1 of 50 allowed.\r\n",
                "Pure-FTPd",
                "",
            ),
            (
                b"220-FileZilla Server 0.9.60 beta\r\n220-written by Tim Kosse\r\n",
                "FileZilla ftpd",
                "0.9.60",
            ),
            (b"220-FileZilla Server version 0.9.41 beta\r\n", "FileZilla ftpd", "0.9.41"),
            (b"220 Microsoft FTP Service\r\n", "Microsoft ftpd", ""),
        ],
    )
    def test_products(self, banner: bytes, product: str, version: str) -> None:
        found = identify(21, banner, None)
        assert (found.name, found.product, found.version) == ("ftp", product, version)
        assert found.detection == "banner"
        assert found.confidence == CONFIDENCE_PRODUCT

    def test_proftpd_distribution_hint(self) -> None:
        found = identify(21, b"220 ProFTPD 1.3.5e Server (Debian) [10.20.0.7]\r\n", None)
        assert found.os_hint == "Debian"

    def test_microsoft_ftp_implies_windows(self) -> None:
        assert identify(21, b"220 Microsoft FTP Service\r\n", None).os_hint == "Windows"

    def test_generic_ftp_greeting_names_no_product(self) -> None:
        found = identify(UNNAMED_PORT, b"220 Welcome to the FTP service.\r\n", None)
        assert (found.name, found.product, found.confidence) == ("ftp", "", CONFIDENCE_PROTOCOL)

    def test_bare_220_is_decided_by_the_port_with_low_confidence(self) -> None:
        on_ftp = identify(21, b"220 ready\r\n", None)
        on_smtp = identify(25, b"220 ready\r\n", None)
        assert (on_ftp.name, on_ftp.confidence) == ("ftp", CONFIDENCE_WEAK)
        assert (on_smtp.name, on_smtp.confidence) == ("smtp", CONFIDENCE_WEAK)

    def test_bare_220_on_an_unnamed_port_is_not_guessed(self) -> None:
        found = identify(UNNAMED_PORT, b"220 ready\r\n", None)
        assert found == Identified()

    @pytest.mark.parametrize(
        ("port", "banner", "name", "product"),
        [
            (21, b"220-Welcome to ProFTPD\r\n220 Service ready\r\n", "ftp", "ProFTPD"),
            (
                21,
                b"220-This server runs ProFTPD\r\n220-2 users online\r\n220 ready\r\n",
                "ftp",
                "ProFTPD",
            ),
            (21, b"220-FileZilla Server\r\n220 Welcome\r\n", "ftp", "FileZilla ftpd"),
            (21, b"220-FileZilla Server\n220 Welcome\n", "ftp", "FileZilla ftpd"),
            (21, b"220-Microsoft FTP Service\r\n220 (Version 9.9)\r\n", "ftp", "Microsoft ftpd"),
            (
                25,
                b"220-mx.example.com ESMTP Exim\r\n220 4 messages queued\r\n",
                "smtp",
                "Exim smtpd",
            ),
            (
                25,
                b"220-mail.example.com ESMTP Sendmail\r\n220 2026 ready\r\n",
                "smtp",
                "Sendmail",
            ),
            (25, b"220-mx.lab.test ESMTP Postfix\r\n220 (3.7.11)\r\n", "smtp", "Postfix smtpd"),
            (110, b"+OK Dovecot\r\n(Ubuntu) ready.\r\n", "pop3", "Dovecot"),
        ],
    )
    def test_next_line_of_a_multi_line_greeting_is_never_the_version(
        self, port: int, banner: bytes, name: str, product: str
    ) -> None:
        # Joined with a space, "ProFTPD" + "220 Service ready" used to read
        # as "ProFTPD 220": the reply code of the next line became a version.
        found = identify(port, banner, None)
        assert (found.name, found.product, found.version, found.os_hint) == (
            name,
            product,
            "",
            "Windows" if product == "Microsoft ftpd" else "",
        )

    def test_product_and_version_on_a_later_line_are_still_found(self) -> None:
        banner = b"220-Welcome to the lab\r\n220 ProFTPD 1.3.5e Server (Debian) ready\r\n"
        found = identify(21, banner, None)
        assert (found.product, found.version, found.os_hint) == ("ProFTPD", "1.3.5e", "Debian")


class TestSmtp:
    def test_postfix_on_debian(self) -> None:
        found = identify(25, b"220 mail.lab.test ESMTP Postfix (Debian/GNU)\r\n", None)
        assert (found.name, found.product, found.version, found.os_hint) == (
            "smtp",
            "Postfix smtpd",
            "",
            "Debian",
        )

    def test_postfix_on_ubuntu(self) -> None:
        found = identify(25, b"220 mx1.lab.test ESMTP Postfix (Ubuntu)\r\n", None)
        assert (found.product, found.os_hint) == ("Postfix smtpd", "Ubuntu")

    def test_postfix_configured_to_show_its_version(self) -> None:
        found = identify(25, b"220 mail.lab.test ESMTP Postfix (3.7.11)\r\n", None)
        assert (found.product, found.version, found.os_hint) == ("Postfix smtpd", "3.7.11", "")

    def test_exim(self) -> None:
        banner = b"220 mail.lab.test ESMTP Exim 4.96 Tue, 01 Dec 2026 10:00:00 +0000\r\n"
        found = identify(25, banner, None)
        assert (found.name, found.product, found.version) == ("smtp", "Exim smtpd", "4.96")

    def test_sendmail(self) -> None:
        banner = b"220 mail.lab.test ESMTP Sendmail 8.15.2/8.15.2; Tue, 1 Dec 2026 10:00:00 GMT\r\n"
        found = identify(25, banner, None)
        assert (found.name, found.product, found.version) == ("smtp", "Sendmail", "8.15.2")

    def test_microsoft_esmtp(self) -> None:
        banner = (
            b"220 EX01.corp.lab.test Microsoft ESMTP MAIL Service, Version: 10.0.17763.1 "
            b"ready at  Tue, 1 Dec 2026 10:00:00 +0100\r\n"
        )
        found = identify(25, banner, None)
        assert (found.product, found.version, found.os_hint) == (
            "Microsoft ESMTP",
            "10.0.17763.1",
            "Windows",
        )

    def test_mail_server_whose_hostname_contains_ftp_is_smtp(self) -> None:
        found = identify(21, b"220 ftp.lab.test ESMTP Postfix\r\n", None)
        assert (found.name, found.product) == ("smtp", "Postfix smtpd")

    def test_unknown_smtp_server(self) -> None:
        found = identify(587, b"220 mx.lab.test ESMTP ready\r\n", None)
        assert (found.name, found.product, found.confidence) == ("smtp", "", CONFIDENCE_PROTOCOL)


class TestPop3AndImap:
    def test_dovecot_pop3(self) -> None:
        found = identify(110, b"+OK Dovecot ready.\r\n", None)
        assert (found.name, found.product, found.version) == ("pop3", "Dovecot", "")

    def test_dovecot_pop3_on_ubuntu(self) -> None:
        found = identify(110, b"+OK Dovecot (Ubuntu) ready.\r\n", None)
        assert (found.product, found.os_hint) == ("Dovecot", "Ubuntu")

    def test_dovecot_imap(self) -> None:
        banner = (
            b"* OK [CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+ "
            b"STARTTLS AUTH=PLAIN] Dovecot (Debian) ready.\r\n"
        )
        found = identify(143, banner, None)
        assert (found.name, found.product, found.os_hint) == ("imap", "Dovecot", "Debian")

    def test_other_pop3_and_imap_servers_get_no_product(self) -> None:
        pop3 = identify(110, b"+OK POP3 server ready <1896.697170952@lab.test>\r\n", None)
        imap = identify(143, b"* OK IMAP4rev1 Service Ready\r\n", None)
        assert (pop3.name, pop3.product) == ("pop3", "")
        assert (imap.name, imap.product) == ("imap", "")


class TestMysql:
    def test_mysql_on_ubuntu(self) -> None:
        found = identify(3306, mysql_handshake(b"8.0.36-0ubuntu0.22.04.1"), None)
        assert (found.name, found.product, found.version, found.os_hint) == (
            "mysql",
            "MySQL",
            "8.0.36",
            "Ubuntu",
        )
        assert "8.0.36-0ubuntu0.22.04.1" in found.extra_info

    def test_plain_mysql_version(self) -> None:
        found = identify(3306, mysql_handshake(b"5.7.44"), None)
        assert (found.product, found.version, found.os_hint) == ("MySQL", "5.7.44", "")
        assert found.extra_info == "protocol 10"

    def test_mariadb_with_replication_prefix(self) -> None:
        found = identify(3306, mysql_handshake(b"5.5.5-10.11.6-MariaDB-0+deb12u1"), None)
        assert (found.product, found.version, found.os_hint) == ("MariaDB", "10.11.6", "Debian")

    def test_mariadb_without_prefix(self) -> None:
        found = identify(3306, mysql_handshake(b"11.2.2-MariaDB"), None)
        assert (found.product, found.version, found.os_hint) == ("MariaDB", "11.2.2", "")

    def test_recognised_on_any_port(self) -> None:
        assert identify(UNNAMED_PORT, mysql_handshake(b"8.0.36"), None).name == "mysql"

    @pytest.mark.parametrize(
        ("version_text", "version", "os_hint"),
        [
            (b"5.7.44-log", "5.7.44", ""),
            (b"8.0.36-debug", "8.0.36", ""),
            (b"5.5.31-enterprise-commercial-advanced-log", "5.5.31", ""),
            (b"5.7.44-ndb-7.6.28-cluster-gpl", "5.7.44", ""),
            (b"5.7.42-0ubuntu0.18.04.1-log", "5.7.42", "Ubuntu"),
            (b"5.5.62-0+deb8u1", "5.5.62", "Debian"),
            (b"8.0.35-27", "8.0.35", ""),
        ],
    )
    def test_mysql_build_and_package_suffixes_are_still_mysql(
        self, version_text: bytes, version: str, os_hint: str
    ) -> None:
        found = identify(3306, mysql_handshake(version_text), None)
        assert (found.product, found.version, found.os_hint) == ("MySQL", version, os_hint)

    @pytest.mark.parametrize(
        "version_text",
        [
            b"8.0.11-TiDB-v7.5.1",
            b"5.7.25-TiDB-v6.5.0",
            b"8.0.30-Vitess",
            b"5.7.32-SingleStore",
            b"5.7.mysql_aurora.2.11.2",
            b"8.0.99-some-fork-nobody-listed",
            b"8",
        ],
    )
    def test_compatible_server_that_names_itself_is_not_called_mysql(
        self, version_text: bytes
    ) -> None:
        # The number is the MySQL version the server is compatible with, not
        # its own: reporting it would attach that release's CVEs to another
        # product. The protocol is certain, and the string stays visible.
        found = identify(3306, mysql_handshake(version_text), None)
        assert found == Identified(
            name="mysql",
            extra_info=f"protocol 10; version string {version_text.decode()}",
            detection="banner",
            confidence=CONFIDENCE_PROTOCOL,
        )

    def test_host_not_allowed_error_names_the_product_but_no_version(self) -> None:
        packet = mysql_error(
            1130, b"Host '10.20.0.99' is not allowed to connect to this MariaDB server"
        )
        found = identify(3306, packet, None)
        assert (found.name, found.product, found.version) == ("mysql", "MariaDB", "")

    def test_handshake_with_unprintable_version_is_rejected(self) -> None:
        found = identify(UNNAMED_PORT, mysql_handshake(b"8.0\x1b[31m"), None)
        assert found == Identified()

    def test_handshake_without_terminator_is_rejected(self) -> None:
        packet = b"\x40\x00\x00\x00\x0a" + b"8" * 200
        assert identify(UNNAMED_PORT, packet, None) == Identified()


class TestSmallProtocols:
    def test_vnc(self) -> None:
        found = identify(5900, b"RFB 003.008\n", None)
        assert (found.name, found.product, found.version) == ("vnc", "", "")
        assert found.extra_info == "protocol 3.8"
        assert found.detection == "banner"

    def test_rsync(self) -> None:
        found = identify(873, b"@RSYNCD: 31.0\n", None)
        assert (found.name, found.product, found.extra_info) == ("rsync", "", "protocol 31.0")

    def test_rsync_with_digest_list(self) -> None:
        found = identify(873, b"@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4\n", None)
        assert (found.name, found.extra_info) == ("rsync", "protocol 31.0")

    def test_telnet_negotiation(self) -> None:
        # IAC DO TERMINAL-TYPE, IAC DO TSPEED, IAC WILL ECHO
        found = identify(23, b"\xff\xfd\x18\xff\xfd\x20\xff\xfb\x01", None)
        assert (found.name, found.product, found.detection) == ("telnet", "", "banner")

    def test_telnet_on_an_unusual_port(self) -> None:
        assert identify(UNNAMED_PORT, b"\xff\xfb\x03\xff\xfb\x01", None).name == "telnet"

    def test_lone_0xff_is_not_telnet(self) -> None:
        assert identify(UNNAMED_PORT, b"\xff\x00\x00\x00", None) == Identified()


class TestHttp:
    @pytest.mark.parametrize(
        ("server", "product", "version", "os_hint"),
        [
            ("Apache/2.4.57 (Debian)", "Apache httpd", "2.4.57", "Debian"),
            ("Apache/2.4.52 (Ubuntu)", "Apache httpd", "2.4.52", "Ubuntu"),
            ("Apache/2.4.58 (Win64) OpenSSL/3.1.3 PHP/8.2.12", "Apache httpd", "2.4.58", "Windows"),
            ("Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips", "Apache httpd", "2.4.6", "CentOS"),
            ("Apache/2.4.57 (Unix)", "Apache httpd", "2.4.57", ""),
            ("Apache", "Apache httpd", "", ""),
            ("nginx/1.24.0", "nginx", "1.24.0", ""),
            ("nginx/1.18.0 (Ubuntu)", "nginx", "1.18.0", "Ubuntu"),
            ("nginx", "nginx", "", ""),
            ("Microsoft-IIS/10.0", "Microsoft IIS httpd", "10.0", "Windows"),
            ("lighttpd/1.4.69", "lighttpd", "1.4.69", ""),
            ("gunicorn/21.2.0", "gunicorn", "21.2.0", ""),
            ("Werkzeug/3.0.1 Python/3.11.2", "Werkzeug", "3.0.1", ""),
            ("Jetty(9.4.51.v20230217)", "Jetty", "9.4.51.v20230217", ""),
            ("Apache Tomcat/9.0.80", "Apache Tomcat", "9.0.80", ""),
            ("cloudflare", "cloudflare", "", ""),
        ],
    )
    def test_server_header(self, server: str, product: str, version: str, os_hint: str) -> None:
        found = identify(8080, b"", http_response(server))
        assert (found.name, found.product, found.version, found.os_hint) == (
            "http",
            product,
            version,
            os_hint,
        )
        assert found.detection == "banner"
        assert found.confidence == CONFIDENCE_PRODUCT

    def test_additional_components_are_kept_as_extra_info(self) -> None:
        found = identify(80, b"", http_response("Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips"))
        assert found.extra_info == "OpenSSL/1.0.2k-fips"
        unix = identify(80, b"", http_response("Apache/2.4.57 (Unix)"))
        assert unix.extra_info == "(Unix)"

    def test_coyote_connector_version_is_not_a_tomcat_version(self) -> None:
        found = identify(8080, b"", http_response("Apache-Coyote/1.1"))
        assert found.product == "Apache Tomcat/Coyote JSP engine"
        # Nothing may turn "1.1" into a CPE for Tomcat 1.1.
        assert lookup_product(found.product) == ()

    @pytest.mark.parametrize(
        "server", ["Apache TomEE", "Apache Jserv 1.1", "Apache Tika 2.9", "Apache Jserv/1.1.2"]
    )
    def test_other_apache_foundation_product_is_not_called_apache_httpd(self, server: str) -> None:
        found = identify(8080, b"", http_response(server))
        assert found == Identified(
            name="http",
            extra_info=f"Server: {server}",
            detection="banner",
            confidence=CONFIDENCE_PROTOCOL,
        )

    def test_apache_httpd_with_a_comment_but_no_version_is_still_apache_httpd(self) -> None:
        found = identify(80, b"", http_response("Apache (Debian)"))
        assert (found.product, found.version, found.os_hint) == ("Apache httpd", "", "Debian")

    def test_docker_engine_api(self) -> None:
        found = identify(2375, b"", http_response("Docker/24.0.7 (linux)", "404 Not Found"))
        assert (found.name, found.product, found.version) == ("docker", "Docker", "24.0.7")

    def test_response_without_server_header(self) -> None:
        found = identify(UNNAMED_PORT, b"", http_response(None))
        assert found == Identified(name="http", detection="banner", confidence=CONFIDENCE_PROTOCOL)

    def test_header_name_is_case_insensitive_and_lf_only_works(self) -> None:
        head = b"HTTP/1.0 200 OK\nSERVER:   nginx/1.24.0\n\n"
        assert identify(80, b"", head).version == "1.24.0"

    def test_server_text_in_the_body_is_ignored(self) -> None:
        head = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nServer: Apache/2.4.49\r\n"
        found = identify(80, b"", head)
        assert (found.name, found.product, found.version) == ("http", "", "")

    def test_unparseable_server_value_is_shown_but_not_interpreted(self) -> None:
        found = identify(80, b"", http_response("2.4.49 <script>alert(1)</script>"))
        assert (found.product, found.version) == ("", "")
        assert found.extra_info.startswith("Server: 2.4.49")

    def test_unprompted_http_response_is_recognised_from_the_banner(self) -> None:
        found = identify(UNNAMED_PORT, http_response("nginx/1.24.0", "400 Bad Request"), None)
        assert (found.name, found.product) == ("http", "nginx")

    def test_non_http_answer_to_the_probe_falls_back_to_the_table(self) -> None:
        found = identify(8080, b"", b"\x15\x03\x01\x00\x02\x02\x46")  # a TLS alert
        assert found == Identified(name="http", detection="table", confidence=CONFIDENCE_TABLE)

    @pytest.mark.parametrize(
        ("answer", "name", "product", "version"),
        [
            (b"220 mail.lab.test ESMTP Postfix\r\n", "smtp", "Postfix smtpd", ""),
            (
                b"220 mail.lab.test ESMTP Exim 4.96 Tue, 01 Dec 2026 10:00:00 +0000\r\n"
                b"500 unrecognized command\r\n",
                "smtp",
                "Exim smtpd",
                "4.96",
            ),
            (
                b"220 mail.lab.test ESMTP Postfix\r\n502 5.5.2 Error: command not recognized\r\n",
                "smtp",
                "Postfix smtpd",
                "",
            ),
            (b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n", "ssh", "OpenSSH", "9.2p1"),
            (
                b"220 (vsFTPd 3.0.3)\r\n530 Please login with USER and PASS.\r\n",
                "ftp",
                "vsftpd",
                "3.0.3",
            ),
            (b"+OK Dovecot ready.\r\n-ERR Unknown command.\r\n", "pop3", "Dovecot", ""),
        ],
    )
    def test_late_greeting_in_reply_to_the_probe_is_identified_as_what_it_is(
        self, answer: bytes, name: str, product: str, version: str
    ) -> None:
        # A slow server on an HTTP-looking port: its greeting arrives only
        # after the HEAD request went out. The port is 8080, the service is not.
        found = identify(8080, b"", answer)
        assert (found.name, found.product, found.version) == (name, product, version)
        assert found.detection == "banner"

    def test_summary_keeps_status_and_server_only(self) -> None:
        summary = http_summary(http_response("Apache/2.4.57 (Debian)"))
        assert summary == "HTTP/1.1 200 OK Server: Apache/2.4.57 (Debian)"
        assert "secret-value" not in summary

    def test_summary_of_garbage_is_sanitised_and_capped(self) -> None:
        summary = http_summary(b"\x00\x1b[2J" + b"x" * 50_000)
        assert "\x1b" not in summary
        assert len(summary) <= MAX_BANNER_CHARS


# What servers answer to plain HTTP on their TLS port. Go's reply is the exact
# byte string from src/net/http/server.go; the Apache and nginx answers are
# built from the pages in their sources (mod_ssl's reason in the default 400
# page; nginx's 497 page, whose body nginx leaves out for HEAD).
GO_TLS_REFUSAL = (
    b"HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n"
)
APACHE_TLS_REFUSAL = (
    b"HTTP/1.1 400 Bad Request\r\n"
    b"Server: Apache/2.4.62 (Debian)\r\n"
    b"Connection: close\r\n"
    b"Content-Type: text/html; charset=iso-8859-1\r\n\r\n"
    b'<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n'
    b"<html><head>\n<title>400 Bad Request</title>\n</head><body>\n"
    b"<h1>Bad Request</h1>\n"
    b"<p>Your browser sent a request that this server could not understand.<br />\n"
    b"Reason: You're speaking plain HTTP to an SSL-enabled server port.<br />\n"
    b" Instead use the HTTPS scheme to access this URL, please.<br />\n</p>\n"
)
NGINX_TLS_REFUSAL_GET = (
    b"HTTP/1.1 400 Bad Request\r\n"
    b"Server: nginx/1.27.3\r\n"
    b"Content-Type: text/html\r\n"
    b"Connection: close\r\n\r\n"
    b"<html>\r\n<head><title>400 The plain HTTP request was sent to HTTPS port</title>"
    b"</head>\r\n<body>\r\n<center><h1>400 Bad Request</h1></center>\r\n"
    b"<center>The plain HTTP request was sent to HTTPS port</center>\r\n"
)
NGINX_TLS_REFUSAL_HEAD = NGINX_TLS_REFUSAL_GET.split(b"\r\n\r\n", 1)[0] + b"\r\n\r\n"


class TestPlainHttpRefusal:
    @pytest.mark.parametrize(
        ("reply", "server"),
        [
            (GO_TLS_REFUSAL, "Go net/http"),
            (APACHE_TLS_REFUSAL, "Apache httpd mod_ssl"),
            (NGINX_TLS_REFUSAL_GET, "nginx"),
        ],
    )
    def test_known_refusals_name_the_server(self, reply: bytes, server: str) -> None:
        assert plain_http_refusal(reply) == server
        assert is_bad_request(reply)

    def test_nginx_answer_to_head_is_only_a_bare_400(self) -> None:
        # Without the body there is nothing that says "TLS": the scanner has
        # to confirm it with a handshake.
        assert plain_http_refusal(NGINX_TLS_REFUSAL_HEAD) is None
        assert is_bad_request(NGINX_TLS_REFUSAL_HEAD)

    def test_the_phrase_is_not_enough_without_a_400(self) -> None:
        # A page about HTTPS on a working plain-HTTP site is not a refusal.
        page = b"HTTP/1.1 200 OK\r\n\r\nClient sent an HTTP request to an HTTPS server."
        assert plain_http_refusal(page) is None
        assert plain_http_refusal(b"Client sent an HTTP request to an HTTPS server.") is None

    @pytest.mark.parametrize(
        "reply",
        [
            b"HTTP/1.1 400 Bad Request\r\nServer: Apache\r\n\r\n",
            b"HTTP/1.1 4000 Bad\r\n\r\nClient sent an HTTP request to an HTTPS server.",
            b"HTTP/1.1 404 Not Found\r\n\r\nThe plain HTTP request was sent to HTTPS port",
            b"",
            b"\x15\x03\x01\x00\x02\x02\x46",
        ],
    )
    def test_other_answers_are_no_refusal(self, reply: bytes) -> None:
        assert plain_http_refusal(reply) is None

    def test_is_bad_request_reads_only_the_status_line(self) -> None:
        assert is_bad_request(b"HTTP/1.0 400\r\n\r\n")
        assert not is_bad_request(b"HTTP/1.1 200 OK\r\n\r\n400")
        assert not is_bad_request(b"HTTP/1.1 4001 X\r\n\r\n")

    def test_phrase_beyond_the_examined_bytes_is_ignored(self) -> None:
        late = b"HTTP/1.0 400 Bad Request\r\n\r\n" + b"x" * 9000 + GO_TLS_REFUSAL[-48:]
        assert plain_http_refusal(late) is None

    def test_the_refusal_is_still_identified_as_http(self) -> None:
        found = identify(UNNAMED_PORT, b"", GO_TLS_REFUSAL)
        assert found.name == "http"
        assert http_summary(GO_TLS_REFUSAL) == "HTTP/1.0 400 Bad Request"


class TestProductNamesMatchTheCpeTable:
    """The spellings used here must be the ones the CPE table looks up."""

    @pytest.mark.parametrize(
        ("port", "banner", "http_head"),
        [
            (22, b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n", None),
            (22, b"SSH-2.0-dropbear_2022.83\r\n", None),
            (21, b"220 (vsFTPd 3.0.3)\r\n", None),
            (21, b"220 ProFTPD 1.3.5e Server (Debian)\r\n", None),
            (21, b"220---------- Welcome to Pure-FTPd ----------\r\n", None),
            (25, b"220 mail.lab.test ESMTP Postfix (Debian/GNU)\r\n", None),
            (25, b"220 mail.lab.test ESMTP Exim 4.96 Tue, 01 Dec 2026\r\n", None),
            (25, b"220 mail.lab.test ESMTP Sendmail 8.15.2/8.15.2; Tue\r\n", None),
            (110, b"+OK Dovecot ready.\r\n", None),
            (3306, mysql_handshake(b"8.0.36"), None),
            (3306, mysql_handshake(b"5.5.5-10.11.6-MariaDB-0+deb12u1"), None),
            (80, b"", http_response("Apache/2.4.57 (Debian)")),
            (80, b"", http_response("nginx/1.24.0")),
            (80, b"", http_response("Microsoft-IIS/10.0")),
            (80, b"", http_response("lighttpd/1.4.69")),
        ],
    )
    def test_product_is_known_to_the_cpe_table(
        self, port: int, banner: bytes, http_head: bytes | None
    ) -> None:
        found = identify(port, banner, http_head)
        assert found.product
        assert lookup_product(found.product) != ()


class TestFallbackAndHostileInput:
    def test_unknown_banner_falls_back_to_the_port_table(self) -> None:
        found = identify(6379, b"-ERR unknown command 'x' 7.2.4\r\n", None)
        assert found == Identified(name="redis", detection="table", confidence=CONFIDENCE_TABLE)

    def test_no_banner_falls_back_to_the_port_table(self) -> None:
        found = identify(445, b"", None)
        assert found == Identified(
            name="microsoft-ds", detection="table", confidence=CONFIDENCE_TABLE
        )

    def test_unknown_port_and_unknown_banner_claims_nothing(self) -> None:
        assert identify(UNNAMED_PORT, b"hello 1.2.3 world\r\n", None) == Identified()
        assert identify(UNNAMED_PORT, b"", None) == Identified()

    @pytest.mark.parametrize(
        "banner",
        [
            bytes(range(256)) * 8,
            b"\x00" * 4096,
            b"\xff" * 4096,
            b"SSH-",
            b"SSH-2.0-",
            b"SSH-2.0-" + b"A" * 5000,
            b"220",
            b"220-",
            b"220 " + b"(" * 5000,
            b"+OK " + b"Dovecot (" * 2000,
            b"RFB ",
            b"@RSYNCD: ",
            b"\x0a",
            b"\xff\xff\xff\x00\x0a" + b"9" * 5000,
            b"HTTP/1.1 200 OK\r\nServer: " + b"a/" * 5000,
            b"HTTP/1.1 200 OK\r\n" + b"Server\r\n" * 5000,
            b"HTTP/1.1 200 OK\r\nServer: Apache" + b" (" * 5000,
        ],
    )
    def test_garbage_never_raises_and_never_yields_a_version(self, banner: bytes) -> None:
        for port in (22, 80, UNNAMED_PORT):
            assert identify(port, banner, None).version == ""
            assert identify(port, b"", banner).version == ""

    def test_text_copied_from_a_banner_is_bounded(self) -> None:
        server = "X" * 41 + "/1." + "9" * 500 + " (" + "c" * 500 + ") " + "tail " * 500
        found = identify(80, b"", http_response(server))
        assert len(found.product) <= 41
        assert len(found.version) <= 40
        assert len(found.extra_info) <= 120

    def test_very_long_hostile_input_returns_quickly(self) -> None:
        megabyte = 1024 * 1024
        hostile = [
            b"SSH-2.0-" + b"a " * megabyte,
            b"220 " + b"ProFTPD " * megabyte,
            b"220 " + b"(vsFTPd 1" * megabyte,
            b"220 x ESMTP Postfix " + b"(" * megabyte,
            b"+OK " + b"Dovecot (" * megabyte,
            b"HTTP/1.1 200 OK\r\nServer: " + b"A" * megabyte + b"/" + b"1" * megabyte,
            b"HTTP/1.1 200 OK\r\n" + b"X: y\r\n" * megabyte,
            b"\xff\xfd" * megabyte,
            b"\x00" * megabyte,
        ]
        started = time.process_time()
        for raw in hostile:
            identify(21, raw, None)
            identify(80, b"", raw)
            sanitize_banner(raw)
            http_summary(raw)
        # Generous: the point is "milliseconds, not minutes" on slow CI.
        assert time.process_time() - started < 2.0


class TestPorts:
    def test_common_ports_are_valid_unique_and_about_150(self) -> None:
        assert len(set(COMMON_TCP_PORTS)) == len(COMMON_TCP_PORTS)
        assert all(1 <= port <= 65535 for port in COMMON_TCP_PORTS)
        assert 140 <= len(COMMON_TCP_PORTS) <= 160

    def test_the_services_checked_without_authentication_are_covered(self) -> None:
        required = {21, 23, 53, 111, 139, 445, 873, 2049, 2375, 2376, 3389, 6379, 9200}
        required |= {11211, 27017, 5900, 5901, 5902, 5903}
        assert required <= set(COMMON_TCP_PORTS)

    def test_most_common_ports_come_first(self) -> None:
        assert set(COMMON_TCP_PORTS[:10]) >= {80, 443, 22, 21, 23, 25, 445}

    def test_every_common_port_has_a_name(self) -> None:
        assert all(PORT_NAMES.get(port) for port in COMMON_TCP_PORTS)
        assert PORT_NAMES[22] == "ssh"
        assert PORT_NAMES[445] == "microsoft-ds"
        assert PORT_NAMES[3389] == "ms-wbt-server"

    def test_explicit_list_is_honoured_exactly(self) -> None:
        assert resolve_ports(parse_ports("9100,22,65535,8000-8002")) == (
            22,
            8000,
            8001,
            8002,
            9100,
            65535,
        )

    def test_top_n_is_a_prefix_of_the_curated_list(self) -> None:
        assert resolve_ports(parse_ports("top-10")) == COMMON_TCP_PORTS[:10]
        assert resolve_ports(parse_ports("top-1")) == (COMMON_TCP_PORTS[0],)

    def test_top_n_larger_than_the_list_gives_the_whole_list(self) -> None:
        assert resolve_ports(parse_ports("top-1000")) == COMMON_TCP_PORTS

    def test_no_port_that_must_stay_untouched_is_an_http_probe_port(self) -> None:
        assert set(range(9100, 9108)) <= NEVER_SEND_PORTS
        assert not (PLAIN_HTTP_PORTS & NEVER_SEND_PORTS)
        assert not (TLS_HTTP_PORTS & NEVER_SEND_PORTS)

    def test_https_ports_are_the_ports_named_https(self) -> None:
        assert {443, 8443, 6443, 10250, 6984, 8501} <= TLS_HTTP_PORTS
        assert all(PORT_NAMES[port] == "https" for port in TLS_HTTP_PORTS)
        assert not (TLS_HTTP_PORTS & PLAIN_HTTP_PORTS)
        # Named for explicit port lists only: top-N stays the curated list.
        assert not ({6984, 8501} & set(COMMON_TCP_PORTS))
