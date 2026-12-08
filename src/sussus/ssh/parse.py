"""Readers for the output of the SSH command table (``sussus.net.ssh.COMMANDS``).

Everything here is untrusted text from a target: parsers are total (they
return what they can and skip what they cannot read), cap what they keep,
and never execute or evaluate anything. Formats were checked on stock
systems (``docs/data-sources.md``, "OSV (distribution advisories)"):

* ``os-release``: ``KEY=value`` lines, values optionally quoted as in a shell
  assignment (os-release(5));
* ``uname -s -r -m``: three words;
* ``dpkg-query`` with the table's format: ``status\\tbinary\\tversion\\tsource\\t
  source version``; the status is three characters (``ii ``), of which the
  second says whether the package is on disk. The source version can differ
  from the binary's (``bsdutils`` 1:2.41.5-0+deb13u1 is built from
  ``util-linux`` 2.41.5-0+deb13u1), and advisories name the source;
* ``rpm -qa`` with the table's format: name, epoch number, version, release,
  arch and the source RPM's file name;
* ``/lib/apk/db/installed``: blank-line separated records of ``X:value`` lines
  (``P`` name, ``V`` version, ``A`` arch, ``o`` origin).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

MAX_PACKAGES = 100_000
MAX_FIELD = 256
type PackageFormat = Literal["dpkg", "rpm", "apk"]

_OS_KEY = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
_SAFE = re.compile(r"^[\x21-\x7e]{1,256}$")  # printable ASCII, no space
# dpkg's second status letter: everything but not-installed (n) and
# config-files (c) has files on disk (U unpacked, F half-configured,
# H half-installed, W triggers-awaited, t triggers-pending, i installed).
_DPKG_ON_DISK = frozenset("iUFHWt")


@dataclass(frozen=True, slots=True)
class OsRelease:
    id: str  # "debian", "ubuntu", "alpine", "rocky", ...
    version_id: str  # "12", "24.04", "3.20.3"; "" when absent (Debian testing)
    codename: str
    id_like: tuple[str, ...]
    pretty_name: str
    # NAME: the one field that tells CentOS Stream ("CentOS Stream") from CentOS Linux;
    # both have ID=centos and the same VERSION_ID.
    name: str = ""

    def record(self) -> dict[str, object]:
        return {
            "id": self.id,
            "version_id": self.version_id,
            "codename": self.codename,
            "id_like": list(self.id_like),
            "pretty_name": self.pretty_name,
            "name": self.name,
        }


@dataclass(frozen=True, slots=True)
class Kernel:
    name: str  # "Linux" (uname -s; not "system", a name the architecture test denies)
    release: str  # "6.1.0-18-amd64"
    machine: str  # "x86_64"


@dataclass(frozen=True, slots=True)
class Package:
    """One installed package. ``source`` is the source package (Debian,
    Ubuntu), the origin (Alpine) or the source RPM's name. Debian, Ubuntu and
    Alpine advisories name the source; RPM advisories name the binary, so the
    matcher picks the field by format. RPM versions are ``epoch:version-release``
    with the epoch always written."""

    name: str
    version: str
    arch: str
    source: str
    source_version: str


def _clean(value: str, limit: int = MAX_FIELD) -> str:
    """Printable text only, capped: target text goes into reports and the store."""
    return "".join(c for c in value[:limit] if c.isprintable())


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        inner = value[1:-1]
        if value[0] == '"':
            inner = re.sub(r'\\([$"`\\])', r"\1", inner)
        return inner
    return value


def parse_os_release(text: str) -> OsRelease | None:
    """None when the text has no ``ID``: then the OS is not known."""
    fields: dict[str, str] = {}
    for line in text.splitlines()[:200]:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        if _OS_KEY.fullmatch(key) and key not in fields:
            fields[key] = _clean(_unquote(value))
    os_id = fields.get("ID", "").lower()
    if not os_id or not re.fullmatch(r"[a-z0-9._-]{1,64}", os_id):
        return None
    return OsRelease(
        id=os_id,
        version_id=fields.get("VERSION_ID", "")[:64],
        codename=fields.get("VERSION_CODENAME", "")[:64],
        id_like=tuple(w.lower() for w in fields.get("ID_LIKE", "").split()[:8]),
        pretty_name=fields.get("PRETTY_NAME", "")[:128],
        name=fields.get("NAME", "")[:128],
    )


def parse_uname(text: str) -> Kernel | None:
    words = text.split()
    if len(words) != 3 or not all(_SAFE.fullmatch(w) for w in words):
        return None
    return Kernel(*words)


def complete_lines(text: str) -> list[str]:
    """Lines ended by a newline. A last line without one is where the output
    was cut (``max_output``): ``1.2.3-4`` cut to ``1.2`` would read as an
    older version, so it is dropped."""
    return text.split("\n")[:-1]


def _safe_fields(fields: list[str]) -> bool:
    return all(_SAFE.fullmatch(f) for f in fields)


def parse_dpkg(text: str) -> list[Package]:
    found: list[Package] = []
    for line in complete_lines(text):
        parts = line.split("\t")
        if len(parts) != 5 or len(parts[0]) != 3 or parts[0][1] not in _DPKG_ON_DISK:
            continue
        binary, version, source, source_version = parts[1:]
        if not _safe_fields([binary, version, source, source_version]):
            continue
        name, _, arch = binary.partition(":")
        found.append(Package(name, version, arch, source, source_version))
        if len(found) >= MAX_PACKAGES:
            break
    return found


def _source_rpm_name(source_rpm: str) -> str | None:
    """``tzdata-2026f-1.el9_8.src.rpm`` -> ``tzdata``."""
    for suffix in (".src.rpm", ".nosrc.rpm"):
        if source_rpm.endswith(suffix):
            parts = source_rpm[: -len(suffix)].rsplit("-", 2)
            return parts[0] if len(parts) == 3 and parts[0] else None
    return None


def parse_rpm(text: str) -> list[Package]:
    found: list[Package] = []
    for line in complete_lines(text):
        parts = line.split("\t")
        if len(parts) != 6 or not _safe_fields(parts):
            continue
        name, epoch, version, release, arch, source_rpm = parts
        if not epoch.isdigit() or name == "gpg-pubkey":
            # gpg-pubkey entries are imported signing keys, not software.
            continue
        evr = f"{int(epoch)}:{version}-{release}"
        # RPM advisories name binary packages; the source is kept for reports.
        source = _source_rpm_name(source_rpm) or name
        found.append(Package(name, evr, arch, source, evr))
        if len(found) >= MAX_PACKAGES:
            break
    return found


_MODULE_LABEL = re.compile(r"([a-z][a-z0-9_.+-]{0,63}):([A-Za-z0-9][A-Za-z0-9_.+-]{0,63}):\S*")


def is_module_build(version: str) -> bool:
    """An RPM built in a module stream: ``.module`` in its release
    (``1.module_el8.10.0+4165+3f200bda``, Red Hat ``module+el8``)."""
    return ".module" in version.rpartition("-")[2]


def parse_rpm_modules(text: str) -> dict[str, str]:
    """``rpm -qa --qf '%{NAME}\\t%{MODULARITYLABEL}\\n'`` -> {binary: "module:stream"}.

    A label is ``name:stream:version:context`` (``nodejs:20:8100020260415210249:9edba152``);
    ``(none)`` marks a package outside any module and is left out.
    """
    found: dict[str, str] = {}
    for line in complete_lines(text):
        name, tab, label = line.partition("\t")
        if not tab or not _safe_fields([name, label]) or label == "(none)":
            continue
        match = _MODULE_LABEL.fullmatch(label)
        if match is not None:
            found[name] = f"{match[1]}:{match[2]}"
        if len(found) >= MAX_PACKAGES:
            break
    return found


def parse_apk(text: str) -> list[Package]:
    found: list[Package] = []
    record: dict[str, str] = {}

    def flush() -> None:
        name, version = record.get("P", ""), record.get("V", "")
        if name and version and _safe_fields([name, version]):
            origin = record.get("o", "")
            source = origin if origin and _SAFE.fullmatch(origin) else name
            arch = record.get("A", "")
            found.append(
                Package(name, version, arch if _SAFE.fullmatch(arch) else "", source, version)
            )
        record.clear()

    for line in text.splitlines():
        if not line.strip():
            flush()
            if len(found) >= MAX_PACKAGES:
                return found
            continue
        if len(line) >= 2 and line[1] == ":" and line[0] in "PVAo" and line[0] not in record:
            record[line[0]] = line[2:].strip()
    # No flush here: a complete database ends with a blank line, so a record
    # still open is one the output was cut in (max_output).
    return found[:MAX_PACKAGES]


PARSERS = {"dpkg": parse_dpkg, "rpm": parse_rpm, "apk": parse_apk}


# The world-writable command's start points (net/ssh.py); a path outside them
# is not something that find printed.
FIND_ROOTS = ("/etc", "/usr", "/bin", "/sbin")
MAX_PATHS = 10_000
MAX_PATH = 4096


def parse_find0(output: bytes) -> list[str]:
    """``find -print0`` output: NUL-terminated paths. When the output was cut,
    the last entry may be a prefix of a real path and is dropped. Paths are
    kept as printable text (a name with control characters shows them as
    ``?``), in the order find printed them, without duplicates."""
    # Complete entries end with NUL: the tail after the last one is empty, or
    # the start of a path that max_output cut.
    entries = output.split(b"\0")[:-1]
    paths: list[str] = []
    seen: set[str] = set()
    for raw in entries[:MAX_PATHS]:
        text = raw[:MAX_PATH].decode("utf-8", "replace")
        if not any(text == r or text.startswith(r + "/") for r in FIND_ROOTS):
            continue
        shown = "".join(c if c.isprintable() else "?" for c in text)
        if shown not in seen:
            seen.add(shown)
            paths.append(shown)
    return paths
