"""Compare one SSH host of a Sussus JSON report with its own package manager.

usage: compare.py REPORT.json VULNDB.sqlite apt|dnf PM_OUTPUT [--summary FILE]

PM_OUTPUT is ``apt list --upgradable`` (a security update: a suite ending in
``-security``) or ``dnf updateinfo list --security`` (ADVISORY SEVERITY NEVRA).

Every source package the package manager would update for security and Sussus
did not report is classified, independently of Sussus's matcher:

- ``matcher``: the database holds a fix newer than the installed build for the
  binary's own name or its source package's name. Sussus should have reported
  it: the run fails.
- ``kernel-set-aside``: a kernel source the matcher sets aside because another
  kernel runs (docs/ssh-auth-scanning.md, S2).
- ``data``: no row in the database is newer than the installed build: the
  distribution's advisory data lags its archive, or lacks the advisory.

Source packages only Sussus reports are listed as warnings (a mirror whose
updateinfo lags, or a fix only in the main suite, not ``-security``). The
version check here compares versions without epochs (Rocky's export carries
one-digit epochs), so it is deliberately simpler than the matcher.

Exit status: 0 when nothing is classified ``matcher`` and the host was
scanned and matched; 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from pathlib import Path

from sussus.matching.pkgversion import compare

_APT = re.compile(r"^(\S+?)/(\S+) (\S+) (\S+) \[upgradable from: (\S+)\]")
_DNF = re.compile(r"^([A-Z]+SA-\d{4}:\d+)\s+\S+\s+(\S+)$")
_NEVRA = re.compile(
    r"^(?P<name>.+)-(?:(?P<epoch>\d+):)?(?P<version>[^-]+)-(?P<release>[^-]+)\.[^.]+$"
)


def no_epoch(version: str) -> str:
    return version.split(":", 1)[1] if ":" in version.split("-", 1)[0] else version


def security_updates(kind: str, text: str) -> dict[str, str]:
    """Binary name -> newest security version the package manager offers."""
    found: dict[str, str] = {}
    for line in text.splitlines():
        if kind == "apt":
            m = _APT.match(line)
            if m and any(s.endswith("-security") for s in m[2].split(",")):
                found[m[1]] = m[3]
        else:
            m = _DNF.match(line.strip())
            n = _NEVRA.match(m[2]) if m else None
            if n:
                version = f"{n['version']}-{n['release']}"
                old = found.get(n["name"])
                if old is None or compare("rpm", version, old) > 0:
                    found[n["name"]] = version
    return found


def all_updates(kind: str, text: str) -> dict[str, str]:
    """Binary name -> candidate version, from any suite (apt only)."""
    if kind != "apt":
        return {}
    return {m[1]: m[3] for line in text.splitlines() if (m := _APT.match(line))}


def newer_rows(
    db: sqlite3.Connection, fmt: str, release: str, names: set[str], installed: str
) -> list[str]:
    """Advisories in the database with a non-module fix newer than ``installed``."""
    rows = []
    for name in sorted(names):
        rows += db.execute(
            "SELECT advisory, fixed, kind FROM distro_fix WHERE release = ? AND package = ?",
            (release, name),
        ).fetchall()
    newer = set()
    for advisory, fixed, kind in rows:
        if kind == "module":
            continue
        try:
            if compare(fmt, no_epoch(fixed), no_epoch(installed)) > 0:  # type: ignore[arg-type]
                newer.add(advisory)
        except ValueError:
            continue
    return sorted(newer)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=Path)
    parser.add_argument("db", type=Path)
    parser.add_argument("kind", choices=("apt", "dnf"))
    parser.add_argument("pm_output", type=Path)
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--label", default="")
    args = parser.parse_args()

    report = json.loads(args.report.read_text(encoding="utf-8"))
    hosts = report.get("ssh_hosts") or []
    problems: list[str] = []
    if len(hosts) != 1:
        problems.append(f"expected one SSH host, the report has {len(hosts)}")
        host: dict = {}
    else:
        host = hosts[0]
    matching = host.get("matching") or {}
    if host.get("status") != "ok":
        problems.append(f"login status {host.get('status')!r}")
    if not host.get("inventory_complete"):
        problems.append("package inventory incomplete")
    if not matching.get("release") or not matching.get("data"):
        problems.append(f"no advisory data matched (release {matching.get('release')!r})")
    fmt = "dpkg" if args.kind == "apt" else "rpm"
    release = matching.get("release") or ""

    installed: dict[str, tuple[str, str]] = {}  # binary -> (version, source)
    for name, version, _arch, source, _source_version in host.get("packages") or []:
        old = installed.get(name)
        if old is None or compare(fmt, no_epoch(version), no_epoch(old[0])) < 0:  # type: ignore[arg-type]
            installed[name] = (version, source or name)

    reported = set()
    upstream = set()  # Red Hat fallback findings (docs/ssh-rhel-fallback.md)
    fixed_versions: dict[str, str] = {}
    for finding in report.get("findings") or []:
        if finding.get("plugin_id") == "ssh-package-upstream-fix":
            m = re.match(r"Fixed by Red Hat, not in .+?'s advisories: (\S+) ", finding["title"])
            if m:
                upstream.add(m[1])
        if finding.get("plugin_id") == "ssh-package-update":
            title = finding.get("title", "")
            m = re.match(r"Security updates missing: (\S+) .*fixed in ([^)]+)\)$", title)
            if m:
                reported.add(m[1])
                fixed_versions[m[1]] = m[2]

    offered = security_updates(args.kind, args.pm_output.read_text("utf-8", "replace"))
    by_source: dict[str, list[str]] = {}
    for binary in offered:
        if binary not in installed:
            continue  # a new dependency, not an update of something installed
        by_source.setdefault(installed[binary][1], []).append(binary)

    set_aside = set(matching.get("kernel_sources") or []) - {matching.get("kernel_source")}
    classes: dict[str, list[str]] = {"matcher": [], "kernel-set-aside": [], "data": []}
    db = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True)
    for source, binaries in sorted(by_source.items()):
        if source in reported:
            continue
        if source in set_aside:
            classes["kernel-set-aside"].append(source)
            continue
        if source.startswith(("linux-signed", "linux-meta")) and any(
            r == "linux" or r.startswith("linux-") for r in reported
        ):
            continue  # the kernel's signed or meta packages: reported under the kernel source
        hits: list[str] = []
        for binary in binaries:
            version = installed[binary][0]
            hits += newer_rows(db, fmt, release, {binary, source}, version)
        detail = f"{source} ({', '.join(f'{b} {installed[b][0]}' for b in sorted(binaries)[:3])})"
        if source in upstream:
            detail += " [Red Hat fallback finding]"
        if hits:
            classes["matcher"].append(f"{detail}: {', '.join(sorted(set(hits))[:5])}")
        else:
            classes["data"].append(detail)
    # apt shows only the newest candidate's suites: a security fix superseded by
    # a newer build in -updates is listed under -updates alone. A source Sussus
    # reports counts as confirmed when apt offers any of its binaries at or above
    # the fixed version Sussus names.
    upgradable = all_updates(args.kind, args.pm_output.read_text("utf-8", "replace"))
    only_sussus, newer_elsewhere = [], []
    for source in sorted(reported - set(by_source)):
        fixed = fixed_versions.get(source, "")
        binaries = [
            b
            for b, (_v, src) in installed.items()
            if src == source or (source == "linux" and src.startswith("linux-signed"))
        ]
        if fixed and any(
            b in upgradable and compare(fmt, no_epoch(upgradable[b]), no_epoch(fixed)) >= 0  # type: ignore[arg-type]
            for b in binaries
        ):
            newer_elsewhere.append(source)
        else:
            only_sussus.append(source)

    pretty = (host.get("os") or {}).get("pretty_name", "?")
    lines = [
        f"### {args.label or host.get('host', '?')}: {pretty}",
        "",
        f"- release `{release}`, {len(host.get('packages') or [])} packages,"
        f" kernel `{(host.get('kernel') or {}).get('release', '?')}`",
        f"- package manager: {len(by_source)} source packages with security updates;"
        f" Sussus: {len(reported)}; both: {len(reported & set(by_source))}",
        f"- matcher misses (fail): {len(classes['matcher'])}",
        *[f"  - {x}" for x in classes["matcher"]],
        f"- kernel sources set aside: {', '.join(classes['kernel-set-aside']) or 'none'}",
        f"- data lags the archive (no newer fix in the data): {len(classes['data'])}",
        *[f"  - {x}" for x in classes["data"]],
        f"- only Sussus, apt offers a newer build from another suite: {len(newer_elsewhere)}",
        f"- only Sussus (warning): {', '.join(only_sussus) or 'none'}",
        *(
            [
                f"- Red Hat fallback (Possible): {len(upstream)}"
                f" ({', '.join(sorted(upstream)) or 'none'}); the package manager lists"
                f" {len(upstream & set(by_source))} of them",
            ]
            if matching.get("upstream_fixes") is not None
            else []
        ),
        *[f"- **problem**: {p}" for p in problems],
        "",
    ]
    text = "\n".join(lines)
    print(text)  # noqa: T201
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as out:
            out.write(text + "\n")
    return 1 if classes["matcher"] or problems else 0


if __name__ == "__main__":
    sys.exit(main())
