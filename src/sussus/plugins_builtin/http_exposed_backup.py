"""Backup files and database dumps are served from the web root.

A fixed list of the commonest names. A path is reported only when the answer
is the kind of file its name says, recognised by content, never by status
alone (soft-404 pages answer 200 to everything):

* ZIP: local file header ``PK\\x03\\x04`` or an empty archive's ``PK\\x05\\x06``
  (PKWARE APPNOTE 4.3.7 and 4.3.16);
* gzip: ``1f 8b 08`` (RFC 1952 section 2.3.1), and not a gzip *transfer*
  encoding of an HTML page;
* SQL dump: the header comment of mysqldump, MariaDB, pg_dump or phpMyAdmin;
* PHP source: the file starts with ``<?php``;
* web.config: an XML document whose root element is ``<configuration>``.

Only the first 4 KiB are read. The evidence names the signature, the size
and a hash; dumps and source code may hold personal data and passwords.
"""

from __future__ import annotations

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    HttpResponse,
    LocalizedText,
    NoResult,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Severity,
    fingerprint,
)

READ = 4096
PATHS = (
    ("/backup.zip", "zip"),
    ("/backup.tar.gz", "gzip"),
    ("/backup.tgz", "gzip"),
    ("/site.zip", "zip"),
    ("/www.zip", "zip"),
    ("/backup.sql", "sql"),
    ("/db.sql", "sql"),
    ("/dump.sql", "sql"),
    ("/database.sql", "sql"),
    ("/index.php.bak", "php"),
    ("/config.php.bak", "php"),
    ("/wp-config.php.bak", "php"),
    ("/config.inc.php.bak", "php"),
    ("/web.config.bak", "webconfig"),
)
SQL_HEADERS = (
    "-- MySQL dump ",
    "-- MariaDB dump ",
    "-- PostgreSQL database dump",
    "-- phpMyAdmin SQL Dump",
)
LABELS = {
    "zip": "a ZIP archive",
    "gzip": "a gzip-compressed archive",
    "sql": "an SQL database dump",
    "php": "PHP source code",
    "webconfig": "an IIS/ASP.NET web.config file",
}


class ExposedBackup(Plugin):
    meta = PluginMeta(
        id="http-exposed-backup",
        name="Backup file or database dump exposed by the web server",
        category="web",
        severity=Severity.HIGH,
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cwe=("CWE-530",),
        description=(
            "A backup archive, database dump or copy of a source file is downloadable from the "
            "web root. Such files hold what the application normally protects: source code, "
            "configuration with database passwords, and the stored data itself."
        ),
        remediation=(
            "Remove backups and dumps from the document root and store them where the web "
            "server cannot serve them. Deny backup extensions (.bak, .sql, .zip, .tar.gz) in "
            "the server configuration, and rotate credentials that were in the exposed files."
        ),
        references=(
            "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
            "https://cwe.mitre.org/data/definitions/530.html",
            "https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT",
            "https://www.rfc-editor.org/rfc/rfc1952",
        ),
        applies_to=AppliesTo(
            services=("http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http"),
            ports=(80, 443, 8000, 8008, 8080, 8443, 8888),
        ),
        translations={
            "nb": LocalizedText(
                name="Sikkerhetskopi eller databasedump eksponert av webserveren",
                description=(
                    "Et sikkerhetskopiarkiv, en databasedump eller en kopi av en kildefil kan "
                    "lastes ned fra dokumentroten. Slike filer inneholder det applikasjonen "
                    "normalt beskytter: kildekode, konfigurasjon med databasepassord og selve de "
                    "lagrede dataene."
                ),
                remediation=(
                    "Fjern sikkerhetskopier og dumper fra dokumentroten, og lagre dem et sted "
                    "webserveren ikke kan levere dem fra. Avvis filendelser for sikkerhetskopier "
                    "(.bak, .sql, .zip, .tar.gz) i serverkonfigurasjonen, og bytt ut "
                    "påloggingsinformasjon som lå i de eksponerte filene."
                ),
            )
        },
    )

    @staticmethod
    def signature(kind: str, response: HttpResponse) -> bool:
        """True when the body is the kind of file the path names."""
        body = response.body
        if response.status != 200 or not body:
            return False
        content_type = (response.header("content-type") or "").lower()
        encoded = (response.header("content-encoding") or "").strip().lower()
        if kind == "zip":
            return body.startswith((b"PK\x03\x04", b"PK\x05\x06"))
        if kind == "gzip":
            # A gzip transfer coding of a page also starts with 1f 8b: only a
            # gzip body that is not merely an encoded HTML page counts.
            return body.startswith(b"\x1f\x8b\x08") and not (
                encoded in ("gzip", "x-gzip") and "html" in content_type
            )
        if encoded not in ("", "identity") or "html" in content_type:
            return False  # text checks need the plain body, and never an HTML page
        text = body.decode("utf-8", "replace").lstrip("﻿ \t\r\n")
        if kind == "sql":
            head = text[:READ]
            return any(head.startswith(h) or f"\n{h}" in head[:600] for h in SQL_HEADERS)
        if kind == "php":
            return text.startswith("<?php")
        if kind == "webconfig":
            if text.startswith("<?xml"):
                text = text.split("?>", 1)[-1].lstrip()
            while text.startswith("<!--"):  # Visual Studio's templates begin with a comment
                text = text.partition("-->")[2].lstrip()
            return text.startswith("<configuration>") or text.startswith("<configuration ")
        return False

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        found: list[Observation] = []
        for path, kind in PATHS:
            try:
                response = await ctx.http("GET", path, max_body=READ)
            except OSError as exc:
                if not found:
                    raise
                # What the earlier paths showed stands.
                raise NoResult(f"no answer to GET {path} ({type(exc).__name__})", found) from exc
            if not self.signature(kind, response):
                continue
            length = (response.header("content-length") or "").strip()
            size = length if length.isdigit() and len(length) < 16 else "unknown"
            found.append(
                Observation(
                    summary=(
                        f"GET {path} answered 200 with {LABELS[kind]} "
                        f"(recognised by its content; Content-Length {size})."
                    ),
                    excerpt=(
                        f"signature: {LABELS[kind]}; first bytes {response.body[:4].hex()}; "
                        f"sha256 of the first {len(response.body)} bytes "
                        f"{fingerprint(response.body)}"
                    ),
                    request=f"GET {path}",
                    confidence=Confidence.CONFIRMED,
                    discriminator=path,
                    redacted=True,
                )
            )
        return found


PLUGIN = ExposedBackup()
