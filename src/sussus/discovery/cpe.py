"""CPE names for detected services: parsing, Nmap 2.2 -> 2.3 conversion, product lookup.

The vulnerability database is keyed by CPE 2.3 formatted strings, while
discovery yields either Nmap's CPE 2.2 URIs or just a product name and a
version taken from a banner. This module is the one place where those are
turned into CPE 2.3, so the matcher never has to guess at naming.

Everything here is a pure function with no I/O. The inputs are derived from
what a target sent, so they are treated as hostile: lengths are capped, every
scan is a single linear pass, nothing is evaluated, and a value that cannot be
expressed as a well-formed CPE is rejected instead of being repaired by
guessing.

The conversion rules follow NISTIR 7695 (CPE Naming Specification 2.3, August
2011). They were checked against the specification text on 2026-12-01; the
section numbers in the comments refer to that document.
"""

from __future__ import annotations

import re
import string
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, fields, replace
from functools import lru_cache
from types import MappingProxyType
from typing import Final

__all__ = [
    "ANY",
    "MAX_CPE_CHARS",
    "NA",
    "NMAP_CPE_ALIASES",
    "PRODUCT_CPES",
    "UPDATE_SPLIT_RULES",
    "WEB_PRODUCT_NAMES",
    "Cpe",
    "UpdateSplitRule",
    "apply_update_split",
    "cpe22_uri_to_23",
    "lookup_product",
    "parse_cpe23",
    "quote_value",
    "service_cpes",
    "split_version_update",
    "with_siblings",
]

# The two logical values in their formatted-string spelling (6.2: a lone
# asterisk is ANY, a lone hyphen is NA).
ANY: Final = "*"
NA: Final = "-"

# Longest CPE name accepted in either binding. Real names are well under 200
# characters; the cap bounds the work done on hostile input.
MAX_CPE_CHARS: Final = 1024
# Longest product name looked up and longest version string used. Anything
# longer is not a product name or a version, whatever the target claims.
MAX_PRODUCT_CHARS: Final = 128
MAX_VERSION_CHARS: Final = 128
# Nmap reports a handful of CPEs per service; more than this is not plausible.
MAX_NMAP_CPES: Final = 32

_FS_PREFIX: Final = "cpe:2.3:"
_URI_PREFIX: Final = "cpe:/"
_FS_FIELD_COUNT: Final = 11
_URI_COMPONENT_COUNT: Final = 7
_PARTS: Final = frozenset({"a", "o", "h"})

_ALNUM: Final = frozenset(string.ascii_letters + string.digits)
# Characters that appear unquoted in a formatted string (Figure 6-3,
# "unreserved"). ASCII sets are spelled out because str.isalnum() also
# accepts non-ASCII letters and digits, which 5.3.2 does not allow.
_FS_UNRESERVED: Final = _ALNUM | frozenset("-._")
# Figure 6-3, "punc": printable non-alphanumerics that must be quoted.
_PUNC: Final = frozenset("!\"#$%&'()+,/:;<=>@[]^`{|}~")
_ESCAPE: Final = "\\"
# What may follow a backslash in a formatted string (Figure 6-3, "quoted").
_QUOTABLE: Final = _PUNC | frozenset("*?\\")
# 6.2.2.2 process_quoted_chars: these three lose their quoting when a
# well-formed name is bound to a formatted string.
_UNQUOTED_WHEN_BOUND: Final = frozenset("-._")

# 6.1.3.2 decode(): the only percent-encoded forms that are legal in a URI,
# mapped to their formatted-string spelling. Table 6-1 lists the quoted
# characters; "%01" and "%02" are the unquoted special characters "?" and "*"
# (Table 6-2). Hyphen and period have no percent-encoded form in the table,
# so "%2d" and "%2e" are errors exactly as in the specification.
_PCT_DECODE: Final[Mapping[str, str]] = MappingProxyType(
    {
        "%01": "?",
        "%02": "*",
        **{f"%{ord(char):02x}": _ESCAPE + char for char in "!\"#$%&'()*+,/:;<=>?@[\\]^`{|}~"},
    }
)
# Characters that pass through URI unbinding unchanged once the component is
# lower-cased. Period and hyphen are quoted in the well-formed name (6.1.3.2)
# and unquoted again by the formatted-string binding (6.2.2.2), so the net
# effect is a plain copy.
_URI_PLAIN: Final = frozenset(string.ascii_lowercase + string.digits + "_.-")


def _excerpt(text: str) -> str:
    """A short, escaped excerpt for error messages (the text may be hostile)."""
    return repr(text[:60])


def _check_field(value: str) -> None:
    """Raise ValueError unless ``value`` is one canonical formatted-string field.

    Canonical means: it obeys the "avstring" grammar of Figure 6-3 and every
    character that needs quoting is quoted, so that two equal names always
    have equal text.
    """
    if value in (ANY, NA):
        return
    if not value:
        raise ValueError("empty CPE attribute value")
    # One letter per lexical unit: b = body character (plain or quoted),
    # s = unquoted asterisk, q = unquoted question mark.
    kinds: list[str] = []
    index = 0
    length = len(value)
    while index < length:
        char = value[index]
        if char == _ESCAPE:
            if index + 1 >= length or value[index + 1] not in _QUOTABLE:
                raise ValueError(f"invalid escape sequence in CPE value {_excerpt(value)}")
            kinds.append("b")
            index += 2
            continue
        if char in _FS_UNRESERVED:
            kinds.append("b")
        elif char == "*":
            kinds.append("s")
        elif char == "?":
            kinds.append("q")
        else:
            raise ValueError(f"character {char!r} must be quoted in CPE value {_excerpt(value)}")
        index += 1
    shape = "".join(kinds)
    # 5.3.2 item 4: an unquoted special character may only lead or trail the
    # value: either one asterisk or a run of question marks at each end.
    core = shape[1:] if shape.startswith("s") else shape.lstrip("q")
    core = core[:-1] if core.endswith("s") else core.rstrip("q")
    if not core:
        # Figures 5-1 and 6-3 disagree on values made only of special
        # characters. 5.3.2 item 4 explicitly allows question marks on their
        # own and forbids repeated asterisks, so only the former is accepted.
        if set(shape) != {"q"}:
            raise ValueError(f"misplaced special character in CPE value {_excerpt(value)}")
        return
    if set(core) != {"b"}:
        raise ValueError(f"embedded special character in CPE value {_excerpt(value)}")


def _canonical_field(text: str) -> str:
    """Unbind one formatted-string field and bind it again (6.2.3.2, 6.2.2.2).

    ``add_quoting`` in 6.2.3.2 quotes any unquoted punctuation, and
    ``process_quoted_chars`` in 6.2.2.2 drops the quoting of period, hyphen
    and underscore. Applying both gives the canonical spelling of the field.
    """
    if text in (ANY, NA):
        return text
    out: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == _ESCAPE:
            if index + 1 >= length:
                raise ValueError(f"dangling backslash in CPE value {_excerpt(text)}")
            quoted = text[index + 1]
            if quoted in _UNQUOTED_WHEN_BOUND:
                out.append(quoted)
            elif quoted in _QUOTABLE:
                out.append(_ESCAPE + quoted)
            else:
                raise ValueError(f"invalid escape sequence in CPE value {_excerpt(text)}")
            index += 2
            continue
        if char in _FS_UNRESERVED or char in "*?":
            out.append(char)
        elif char in _PUNC:
            out.append(_ESCAPE + char)
        else:
            # Whitespace, control characters and non-ASCII (5.3.2).
            raise ValueError(f"character {char!r} is not allowed in CPE value {_excerpt(text)}")
        index += 1
    canonical = "".join(out)
    if canonical in (ANY, NA):
        # Only "\-" gets here. 5.3.2 item 6 forbids a quoted hyphen as a whole
        # value; unquoting it would silently turn it into the logical NA.
        raise ValueError(f"a quoted hyphen cannot be a whole CPE value: {_excerpt(text)}")
    _check_field(canonical)
    return canonical


@dataclass(frozen=True, slots=True)
class Cpe:
    """One CPE 2.3 name.

    Attributes are stored in their canonical formatted-string spelling
    (Figure 6-3): ``"*"`` is ANY, ``"-"`` is NA, period, hyphen and underscore
    are plain, and every other non-alphanumeric character is preceded by a
    backslash. Construction validates each attribute, so an instance can
    always be formatted and two instances are equal exactly when their
    formatted strings are. Use ``quote_value`` to turn raw text into an
    attribute value.
    """

    part: str
    vendor: str
    product: str
    version: str = ANY
    update: str = ANY
    edition: str = ANY
    language: str = ANY
    sw_edition: str = ANY
    target_sw: str = ANY
    target_hw: str = ANY
    other: str = ANY

    def __post_init__(self) -> None:
        if self.part not in _PARTS and self.part not in (ANY, NA):
            raise ValueError(f"invalid CPE part {_excerpt(self.part)}")
        total = len(_FS_PREFIX) + _FS_FIELD_COUNT - 1
        for attribute in fields(self):
            value: str = getattr(self, attribute.name)
            _check_field(value)
            total += len(value)
        if total > MAX_CPE_CHARS:
            raise ValueError(f"CPE name longer than {MAX_CPE_CHARS} characters")

    def format(self) -> str:
        """The formatted-string binding (6.2.2.2 bind_to_fs)."""
        values = [getattr(self, attribute.name) for attribute in fields(self)]
        return _FS_PREFIX + ":".join(values)

    def __str__(self) -> str:
        return self.format()


def _split_fs_fields(body: str) -> list[str]:
    """Split on colons that are not preceded by a backslash (6.2.3.2 get_comp_fs)."""
    parts: list[str] = []
    current: list[str] = []
    index = 0
    length = len(body)
    while index < length:
        char = body[index]
        if char == _ESCAPE:
            # Keep the escape and whatever it quotes together. A trailing
            # lone backslash is left for the field check to reject.
            current.append(body[index : index + 2])
            index += 2
            continue
        if char == ":":
            parts.append("".join(current))
            current = []
            if len(parts) >= _FS_FIELD_COUNT:
                # Already one field too many: stop instead of splitting
                # thousands of colons from a hostile string.
                raise ValueError("too many fields in CPE 2.3 formatted string")
        else:
            current.append(char)
        index += 1
    parts.append("".join(current))
    return parts


@lru_cache(maxsize=65536)  # a program's few thousand rows are read again for every service
def parse_cpe23(text: str) -> Cpe:
    """Parse a CPE 2.3 formatted string (6.2.3 unbinding).

    Raises ValueError for anything that is not a well-formed name. Unquoted
    punctuation is accepted and quoted, as the specification's ``add_quoting``
    does, so ``Cpe.format()`` of the result is the canonical spelling. The
    prefix and the part must be lower case, which is how every producer
    writes them; the case of the other values is kept.
    """
    if len(text) > MAX_CPE_CHARS:
        raise ValueError(f"CPE name longer than {MAX_CPE_CHARS} characters")
    if not text.startswith(_FS_PREFIX):
        raise ValueError(f"not a CPE 2.3 formatted string: {_excerpt(text)}")
    raw_fields = _split_fs_fields(text[len(_FS_PREFIX) :])
    if len(raw_fields) != _FS_FIELD_COUNT:
        raise ValueError(
            f"expected {_FS_FIELD_COUNT} fields in CPE 2.3 formatted string, got {len(raw_fields)}"
        )
    return Cpe(*(_canonical_field(raw) for raw in raw_fields))


def quote_value(raw: str) -> str:
    """Turn raw text such as ``"1.0+b1"`` into a CPE attribute value (``"1.0\\+b1"``).

    Every punctuation character is quoted, including ``*`` and ``?``: text
    taken from a target is data, never a wildcard. Raises ValueError for text
    that no CPE value can represent (empty, whitespace, control characters,
    non-ASCII, or a lone hyphen, see 5.3.2).
    """
    if not raw:
        raise ValueError("empty CPE attribute value")
    if raw == "-":
        # 5.3.2 item 6: a quoted hyphen must not be used by itself.
        raise ValueError("a lone hyphen cannot be quoted into a CPE value")
    out: list[str] = []
    for char in raw:
        if char in _FS_UNRESERVED:
            out.append(char)
        elif char in _QUOTABLE:
            out.append(_ESCAPE + char)
        else:
            raise ValueError(f"character {char!r} is not allowed in a CPE value")
    return "".join(out)


def _decode_uri_component(component: str) -> str:
    """6.1.3.2 decode(), producing the formatted-string spelling directly.

    The component must already be lower-cased (decode() starts with
    to_lowercase). Raises ValueError for an illegal percent-encoded form and
    for any character that Figure 6-1 does not allow unencoded; the
    specification recommends that additional check (6.1.3, "a fully robust
    implementation").
    """
    if not component:
        return ANY  # 6.1.2.1.1: a blank component is the logical value ANY
    if component == "-":
        return NA
    out: list[str] = []
    index = 0
    length = len(component)
    while index < length:
        char = component[index]
        if char in _URI_PLAIN:
            out.append(char)
            index += 1
        elif char == "~":
            # Figure 6-1 allows a bare tilde; decode() quotes it (6.1.3.3.7).
            out.append(_ESCAPE + "~")
            index += 1
        elif char == "%":
            decoded = _PCT_DECODE.get(component[index : index + 3])
            if decoded is None:
                raise ValueError("illegal percent-encoded form in CPE URI")
            out.append(decoded)
            index += 3
        else:
            raise ValueError("character not allowed unencoded in CPE URI")
    # decode() also checks that "%01" and "%02" only lead or trail the value.
    # That placement rule is enforced for every attribute when the Cpe is
    # constructed, so it is not repeated here.
    return "".join(out)


def _unbind_uri(uri: str) -> Cpe | None:
    """6.1.3.2 unbind_URI followed by validation; None when the URI is not valid."""
    if len(uri) > MAX_CPE_CHARS:
        return None
    # Checked before lower-casing: str.lower() folds a few non-ASCII letters
    # to ASCII (the Kelvin sign U+212A becomes "k"), which would turn an
    # invalid URI into a valid name for some other product.
    if not uri.isascii():
        return None
    # decode() lower-cases every component; doing it once up front also
    # accepts Nmap's upper-case hex digits ("%2B").
    text = uri.lower()
    if not text.startswith(_URI_PREFIX):
        return None
    components = text[len(_URI_PREFIX) :].split(":")
    if len(components) > _URI_COMPONENT_COUNT:
        return None
    # Figure 6-1: trailing components may be left out; they are blank (ANY).
    components += [""] * (_URI_COMPONENT_COUNT - len(components))
    part, vendor, product, version, update, edition, language = components
    try:
        if part and part not in _PARTS:
            return None
        if edition.startswith("~"):
            # 6.1.3.2 unpack(): "~edition~sw_edition~target_sw~target_hw~other".
            # Fewer than five tildes cannot be unpacked; the pseudocode leaves
            # that case undefined, so it is rejected.
            packed = edition[1:].split("~", 4)
            if len(packed) != 5:
                return None
        else:
            packed = [edition, "", "", "", ""]
        legacy_edition, sw_edition, target_sw, target_hw, other = (
            _decode_uri_component(value) for value in packed
        )
        return Cpe(
            part=part or ANY,
            vendor=_decode_uri_component(vendor),
            product=_decode_uri_component(product),
            version=_decode_uri_component(version),
            update=_decode_uri_component(update),
            edition=legacy_edition,
            language=_decode_uri_component(language),
            sw_edition=sw_edition,
            target_sw=target_sw,
            target_hw=target_hw,
            other=other,
        )
    except ValueError:
        return None


def cpe22_uri_to_23(uri: str) -> str | None:
    """Convert a CPE 2.2 URI (as Nmap reports it) to a CPE 2.3 formatted string.

    Implements 7.1 convert_uri_to_fs: unbind the URI to a well-formed name
    (6.1.3) and bind that to a formatted string (6.2.2). The result is lower
    case. Returns None for anything that is not a valid CPE URI.
    """
    cpe = _unbind_uri(uri)
    return None if cpe is None else cpe.format()


# --- version / update splitting -------------------------------------------


@dataclass(frozen=True, slots=True)
class UpdateSplitRule:
    """A product whose version suffix NVD stores in the update attribute.

    ``pattern`` is matched against the whole lower-case version value and
    must define the named groups ``version`` and ``update``. Add a rule only
    with a stated reason: a wrong split makes every lookup for the product
    miss.
    """

    vendor: str
    product: str
    pattern: re.Pattern[str]
    reason: str


UPDATE_SPLIT_RULES: Final[tuple[UpdateSplitRule, ...]] = (
    UpdateSplitRule(
        vendor="openbsd",
        product="openssh",
        # Digits and literal separators only: no nested or overlapping
        # repetition, so matching is linear in the input length.
        pattern=re.compile(r"(?P<version>[0-9]+(?:\.[0-9]+)*)(?P<update>p[0-9]+)"),
        reason=(
            "Portable OpenSSH announces itself as e.g. 9.2p1, while NVD names it "
            "cpe:2.3:a:openbsd:openssh:9.2:p1 (version 9.2, update p1)."
        ),
    ),
)

_SPLIT_RULES_BY_PRODUCT: Final[Mapping[tuple[str, str], UpdateSplitRule]] = MappingProxyType(
    {(rule.vendor, rule.product): rule for rule in UPDATE_SPLIT_RULES}
)


def split_version_update(vendor: str, product: str, version: str) -> tuple[str, str]:
    """Return ``(version, update)`` for a lower-case vendor, product and version value.

    The version is returned verbatim with update ANY unless a rule in
    ``UPDATE_SPLIT_RULES`` applies to this exact vendor and product.
    """
    rule = _SPLIT_RULES_BY_PRODUCT.get((vendor, product))
    if rule is None:
        return version, ANY
    match = rule.pattern.fullmatch(version)
    if match is None:
        return version, ANY
    return match.group("version"), match.group("update")


def apply_update_split(cpe: Cpe) -> Cpe:
    """Move a version suffix into the update attribute where a rule says so.

    A name that already carries an update is returned unchanged: an explicit
    value is never overwritten by a derived one.
    """
    if cpe.update != ANY:
        return cpe
    version, update = split_version_update(cpe.vendor, cpe.product, cpe.version)
    if update == ANY:
        return cpe
    return replace(cpe, version=version, update=update)


# --- product name -> vendor:product ----------------------------------------

# NOT YET VALIDATED against the official CPE dictionary; validated by a test
# in phase 3 once the local vulnerability database exists. The vendor:product
# pairs below were written from memory and are deliberately limited to
# well-known server software. Do not treat an entry as verified until that
# test has passed.
#
# A product lists more than one pair when NVD has named it under different
# vendors over time (nginx: igor_sysoev, then nginx, then f5). All candidates
# are returned, the name NVD uses for current entries first; the matcher
# decides which ones exist in the database. NVD's names change: in a database
# of 2026-12-26 "f5:nginx" had its newest CVE from February 2025, and the 39 CVEs
# since then stand under "f5:nginx_open_source"; MySQL's stand under
# "oracle:mysql_server" since 2025.
_OPENSSH: Final = (("openbsd", "openssh"),)
_APACHE_HTTPD: Final = (("apache", "http_server"),)
_NGINX: Final = (
    ("f5", "nginx_open_source"),
    ("f5", "nginx"),
    ("nginx", "nginx"),
    ("igor_sysoev", "nginx"),
)
_VSFTPD: Final = (("vsftpd_project", "vsftpd"), ("beasts", "vsftpd"))
_PROFTPD: Final = (("proftpd", "proftpd"),)
_PURE_FTPD: Final = (("pureftpd", "pure-ftpd"),)
_REDIS: Final = (("redis", "redis"), ("redislabs", "redis"))
_MYSQL: Final = (("oracle", "mysql_server"), ("oracle", "mysql"), ("mysql", "mysql"))
_MARIADB: Final = (("mariadb", "mariadb"),)
_POSTGRESQL: Final = (("postgresql", "postgresql"),)
_IIS: Final = (
    ("microsoft", "internet_information_services"),
    ("microsoft", "internet_information_server"),
)
_LIGHTTPD: Final = (("lighttpd", "lighttpd"),)
_DOVECOT: Final = (("dovecot", "dovecot"),)
_POSTFIX: Final = (("postfix", "postfix"),)
_EXIM: Final = (("exim", "exim"), ("university_of_cambridge", "exim"))
_SAMBA: Final = (("samba", "samba"),)
_ELASTICSEARCH: Final = (("elastic", "elasticsearch"), ("elasticsearch", "elasticsearch"))
_MONGODB: Final = (("mongodb", "mongodb"),)
_MEMCACHED: Final = (("memcached", "memcached"),)
_BIND: Final = (("isc", "bind"),)
_DOCKER: Final = (("docker", "docker"), ("mobyproject", "moby"))
_OPENSSL: Final = (("openssl", "openssl"),)
_PHP: Final = (("php", "php"),)
_TOMCAT: Final = (("apache", "tomcat"),)
_JETTY: Final = (("eclipse", "jetty"), ("mortbay", "jetty"))
_EXPRESS: Final = (("openjsf", "express"),)
_NODEJS: Final = (("nodejs", "node.js"),)
_SQUID: Final = (("squid-cache", "squid"),)
_DROPBEAR: Final = (("dropbear_ssh_project", "dropbear_ssh"),)
_HAPROXY: Final = (("haproxy", "haproxy"),)
_OPENLDAP: Final = (("openldap", "openldap"),)
_SENDMAIL: Final = (("sendmail", "sendmail"),)

# Keys are detected product names, lower case with single spaces: Nmap's
# "product" attribute first, then the short name a banner or Server header
# gives. Lookup is by exact name only. Substring matching would identify
# "Apache Tomcat/Coyote JSP engine" (whose version is the connector's, not
# Tomcat's) as Tomcat and report vulnerabilities for the wrong version.
PRODUCT_CPES: Final[Mapping[str, tuple[tuple[str, str], ...]]] = MappingProxyType(
    {
        "openssh": _OPENSSH,
        "apache httpd": _APACHE_HTTPD,
        "apache": _APACHE_HTTPD,
        "nginx": _NGINX,
        "vsftpd": _VSFTPD,
        "proftpd": _PROFTPD,
        "pure-ftpd": _PURE_FTPD,
        "redis key-value store": _REDIS,
        "redis": _REDIS,
        "mysql": _MYSQL,
        "mariadb": _MARIADB,
        "postgresql db": _POSTGRESQL,
        "postgresql": _POSTGRESQL,
        "microsoft iis httpd": _IIS,
        "microsoft-iis": _IIS,
        "lighttpd": _LIGHTTPD,
        "dovecot": _DOVECOT,
        "dovecot imapd": _DOVECOT,
        "dovecot pop3d": _DOVECOT,
        "postfix smtpd": _POSTFIX,
        "postfix": _POSTFIX,
        "exim smtpd": _EXIM,
        "exim": _EXIM,
        "samba smbd": _SAMBA,
        "samba": _SAMBA,
        "elasticsearch": _ELASTICSEARCH,
        "elasticsearch rest api": _ELASTICSEARCH,
        "mongodb": _MONGODB,
        "memcached": _MEMCACHED,
        "isc bind": _BIND,
        "bind": _BIND,
        "docker": _DOCKER,
        "openssl": _OPENSSL,
        "php": _PHP,
        "apache tomcat": _TOMCAT,
        "jetty": _JETTY,
        "node.js express": _EXPRESS,
        "node.js express framework": _EXPRESS,
        "express": _EXPRESS,
        "node.js": _NODEJS,
        "squid http proxy": _SQUID,
        "squid": _SQUID,
        "dropbear sshd": _DROPBEAR,
        "dropbear": _DROPBEAR,
        "haproxy": _HAPROXY,
        "openldap": _OPENLDAP,
        "sendmail": _SENDMAIL,
    }
)

# vendor:product pairs that Nmap's service probes put in their cpe:/a:
# templates for a product in the table above, but that are not among the NVD
# names listed there, mapped to that product's NVD names. Without this, a
# service Nmap identified would get only Nmap's spelling, and the table
# lookup, which knows the NVD names, is skipped whenever Nmap supplied a CPE.
#
# These are Nmap's spellings, NOT names to look for in the CPE dictionary,
# which is why they are kept out of PRODUCT_CPES: the phase-3 test that
# validates that table against the dictionary must not see them. Taken from
# nmap-service-probes (Nmap master) on 2026-12-02, where every cpe:/a:
# template for a product in PRODUCT_CPES was compared with the table; these
# two were the only ones missing.
NMAP_CPE_ALIASES: Final[Mapping[tuple[str, str], tuple[tuple[str, str], ...]]] = MappingProxyType(
    {
        ("vsftpd", "vsftpd"): _VSFTPD,
        ("matt_johnston", "dropbear_ssh_server"): _DROPBEAR,
    }
)

# Web programs that NVD lists under several names, the one in recognition/products.py
# first. One program and one line of version numbers each: Nextcloud's apps and Pi-hole's
# core (which has its own version) are other products. The Red Hat build of Keycloak has
# Keycloak's own numbers, and NVD lists Keycloak's CVEs under it since 2026: of five CVEs
# with versions both there and in Keycloak's own advisories, four had the same fix version
# and one was a release apart (2026-12-27).
# "pivotal_software:rabbitmq" is left out: it also names the Cloud Foundry tile, with a
# CVE for all its versions (CVE-2018-1279).
# Compared with the names in a synced database of 2026-12-26: "vmware:rabbitmq" had 6
# CVEs, "broadcom:rabbitmq_server" 80, and CVE-2026-21589 (KEV) names only the Data
# Center editions of Confluence, Jira and Bitbucket.
WEB_PRODUCT_NAMES: Final[tuple[tuple[tuple[str, str], ...], ...]] = (
    (("adguard", "adguardhome"), ("adguard", "adguard_home")),
    (
        ("atlassian", "bamboo"),
        ("atlassian", "bamboo_server"),
        ("atlassian", "bamboo_data_center"),
    ),
    (
        ("atlassian", "bitbucket"),
        ("atlassian", "bitbucket_server"),
        ("atlassian", "bitbucket_data_center"),
    ),
    (
        ("atlassian", "confluence_server"),
        ("atlassian", "confluence"),
        ("atlassian", "confluence_data_center"),
    ),
    (
        ("atlassian", "jira_server"),
        ("atlassian", "jira"),
        ("atlassian", "jira_data_center"),
        ("atlassian", "jira_software_data_center"),
        ("atlassian", "jira_server_and_data_center"),
    ),
    (("cacti", "cacti"), ("the_cacti_group", "cacti")),
    (("filebrowser", "filebrowser"), ("filebrowser_project", "filebrowser")),
    (("gogs", "gogs"), ("gogits", "gogs")),
    (("netdata", "netdata"), ("my-netdata", "netdata")),
    (("owncloud", "owncloud_server"), ("owncloud", "owncloud")),
    (("pgadmin", "pgadmin_4"), ("pgadmin", "pgadmin")),
    (("redhat", "keycloak"), ("redhat", "build_of_keycloak"), ("keycloak", "keycloak")),
    (
        ("roundcube", "webmail"),
        ("roundcube", "roundcube_webmail"),
        ("roundcube", "roundcube"),
    ),
    (("sonatype", "nexus_repository_manager"), ("sonatype", "nexus")),
    (("traefik", "traefik"), ("containous", "traefik")),
    (("ui", "unifi_network_application"), ("ui", "unifi_controller")),
    (
        ("uptime-kuma_project", "uptime-kuma"),
        ("uptime.kuma", "uptime_kuma"),
        ("uptime_kuma_project", "uptime_kuma"),
    ),
    (("vmware", "rabbitmq"), ("broadcom", "rabbitmq_server")),
)

# vendor:product -> every NVD name the same product goes by. Nmap's own CPE
# for nginx still uses the oldest vendor (igor_sysoev) while current NVD
# entries use f5, so a converted Nmap CPE alone would miss them.
_SIBLINGS: Final[Mapping[tuple[str, str], tuple[tuple[str, str], ...]]] = MappingProxyType(
    {
        **NMAP_CPE_ALIASES,
        **{pair: group for group in PRODUCT_CPES.values() for pair in group},
        **{pair: group for group in WEB_PRODUCT_NAMES for pair in group},
    }
)


def lookup_product(product: str) -> tuple[tuple[str, str], ...]:
    """CPE ``(vendor, product)`` candidates for a detected product name.

    The name is matched case-insensitively and exactly (surrounding and
    repeated whitespace ignored). Returns an empty tuple for an unknown
    product.
    """
    if len(product) > MAX_PRODUCT_CHARS:
        return ()
    # Every key is ASCII. Without this check str.lower() would fold a few
    # non-ASCII letters to ASCII (Kelvin sign U+212A -> "k") and match a
    # product the target never named.
    if not product.isascii():
        return ()
    return PRODUCT_CPES.get(" ".join(product.lower().split()), ())


def _version_value(version: str) -> str:
    """The CPE version value for a detected version string, or ANY if unusable.

    The version is never invented or repaired: surrounding whitespace is
    removed, the text is lower-cased and quoted, and that is all.

    A string with whitespace inside is a description, not a version. Nmap
    reports "2.0.8 or later", "3.X - 4.X" and "8.9p1 Ubuntu 3ubuntu0.6" in
    the same attribute, and picking one word out of those would claim a
    precision the detection does not have (the first two are ranges). Such a
    string, one without any digit, and one no CPE value can represent are all
    treated as "version unknown". That is the safe side: an unknown version is
    reported as such, whereas a wrong one produces false findings and a
    garbage one silently never matches.

    The same goes for Nmap's placeholder for an undetermined component: a
    period-separated component that is just "X", as in "4.X", "2.0.X" or
    "6.x|7.x" (nmap-service-probes has all three, the first two for Exim and
    Apache httpd). Kept as text it would become the exact version "4.x",
    which no vulnerability entry names. Only a component that is exactly "x"
    counts; "1.3.5x" and "1.3.5:x" are ordinary text and kept.
    """
    if len(version) > MAX_VERSION_CHARS:
        return ANY
    # Checked before lower-casing, which would fold the Kelvin sign U+212A to
    # "k" and report a version the target never sent.
    if not version.isascii():
        return ANY
    text = version.strip().lower()
    if not any(char in string.digits for char in text):
        return ANY
    if "x" in text.split("."):
        return ANY
    try:
        # Raises for embedded whitespace, control characters and non-ASCII.
        return quote_value(text)
    except ValueError:
        return ANY


def _has_wildcard(value: str) -> bool:
    """Whether a canonical attribute value contains an unquoted ``*`` or ``?``."""
    index = 0
    length = len(value)
    while index < length:
        char = value[index]
        if char == _ESCAPE:
            index += 2  # a quoted character is literal text
            continue
        if char in "*?":
            return True
        index += 1
    return False


def _names_one_product(cpe: Cpe) -> bool:
    """Whether a converted Nmap CPE identifies one concrete application.

    A name whose vendor or product is ANY or NA, or that carries a wildcard
    in any attribute, is a pattern: by the name-matching rules it stands for
    every product, or every version, it could expand to. Detection reports
    what was seen, so such a name is not evidence of anything and is dropped;
    the product-name table can then still answer. Nmap never emits one (it
    percent-encodes what it substitutes from a response), so nothing real is
    lost. A value that is ANY as a whole is fine everywhere else: that is
    simply an attribute Nmap left out.
    """
    if cpe.part != "a" or cpe.vendor in (ANY, NA) or cpe.product in (ANY, NA):
        return False
    return not any(
        value != ANY and _has_wildcard(value)
        for value in (getattr(cpe, attribute.name) for attribute in fields(cpe))
    )


def with_siblings(cpe: Cpe) -> Iterator[Cpe]:
    """The name itself, then the same product under its other known names."""
    own = (cpe.vendor, cpe.product)
    yield apply_update_split(cpe)
    for vendor, product in _SIBLINGS.get(own, ()):
        if (vendor, product) == own:
            continue
        try:
            sibling = apply_update_split(replace(cpe, vendor=vendor, product=product))
        except ValueError:
            # A longer vendor or product name can push a name that was just
            # under MAX_CPE_CHARS over it. Such a name is not a real one;
            # the sibling is skipped so that service_cpes never raises.
            continue
        yield sibling


def same_product(one: Cpe, other: Cpe) -> bool:
    """Whether ``other`` is ``one`` under that name or another vendor's
    (``igor_sysoev:nginx`` is ``f5:nginx``)."""
    named = (other.vendor, other.product)
    own = (one.vendor, one.product)
    return named == own or named in _SIBLINGS.get(own, ())


def _families() -> dict[tuple[str, str], str]:
    """Every name in the tables above -> the first, in the alphabet, of all that the same
    product goes by. The tables are not symmetric: one name can list another that lists none."""
    first: dict[tuple[str, str], tuple[str, str]] = {}
    groups: list[set[tuple[str, str]]] = []
    for name, others in _SIBLINGS.items():
        group = {name, *others}
        apart = [g for g in groups if g.isdisjoint(group)]
        groups = [*apart, group.union(*(g for g in groups if not g.isdisjoint(group)))]
    for group in groups:
        first |= dict.fromkeys(group, min(group))
    return {name: ":".join(one) for name, one in first.items()}


_FAMILY: Final[Mapping[tuple[str, str], str]] = MappingProxyType(_families())


def product_family(product: str) -> str:
    """One name for all that a product goes by ("f5:nginx" for "igor_sysoev:nginx" too), as
    ``same_product`` holds them for the same. ``product`` itself when the tables have it not."""
    vendor, _, name = product.partition(":")
    return _FAMILY.get((vendor, name), product)


def service_cpes(nmap_cpes: Sequence[str], product: str, version: str) -> tuple[str, ...]:
    """CPE 2.3 formatted strings (applications only) for one detected service.

    Nmap's CPEs are preferred: each valid CPE 2.2 URI is converted, and only
    part "a" is kept because "o" and "h" entries describe the host rather
    than the service. A CPE that does not name one concrete product (vendor
    or product missing, or a wildcard anywhere) is dropped as well. Without a
    usable Nmap CPE the product name is looked up in ``PRODUCT_CPES`` and
    combined with ``version``; an empty or unusable version gives ``"*"``. In
    both cases the version/update split is applied and the same product is
    also returned under its other known vendor names.

    ``version`` is used only with the table lookup. It is never copied into
    an Nmap CPE that lacks a version: a service can carry several CPEs
    (server, module, TLS library) and the version belongs to only one.

    The result is lower case, without duplicates, in order of preference. An
    empty tuple means nothing is known about the product. Never raises.
    """
    found: list[str] = []
    for uri in nmap_cpes[:MAX_NMAP_CPES]:
        cpe = _unbind_uri(uri)
        if cpe is None or not _names_one_product(cpe):
            continue
        found.extend(candidate.format() for candidate in with_siblings(cpe))
    if not found:
        version_value = _version_value(version)
        for vendor, name in lookup_product(product):
            candidate = Cpe(part="a", vendor=vendor, product=name, version=version_value)
            found.append(apply_update_split(candidate).format())
    return tuple(dict.fromkeys(found))
