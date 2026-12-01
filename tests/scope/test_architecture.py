"""Only ``sussus.net`` may contain code that can send traffic.

This keeps the scope guard meaningful: if networking primitives are not
importable anywhere else, nothing else can bypass the guard by accident.
"""

from __future__ import annotations

import ast
from pathlib import Path

import sussus

PACKAGE_ROOT = Path(sussus.__file__).parent
ALLOWED_DIR = PACKAGE_ROOT / "net"

FORBIDDEN_MODULES = {
    "socket",
    "ssl",
    "httpx",
    "http.client",
    "urllib.request",
    "urllib3",
    "requests",
    "aiohttp",
    "subprocess",
    "ftplib",
    "telnetlib",
    "smtplib",
    "dns",
    "paramiko",
}
FORBIDDEN_ATTRIBUTES = {
    ("asyncio", "open_connection"),
    ("asyncio", "start_server"),
    ("asyncio", "create_subprocess_exec"),
    ("asyncio", "create_subprocess_shell"),
    ("os", "system"),
    ("os", "popen"),
}
FORBIDDEN_METHODS = {"create_connection", "create_datagram_endpoint", "getaddrinfo", "sock_connect"}


def _is_forbidden(module: str) -> bool:
    return any(module == m or module.startswith(m + ".") for m in FORBIDDEN_MODULES)


def violations_in(source: str, name: str) -> list[str]:
    found: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found += [f"{name}: import {a.name}" for a in node.names if _is_forbidden(a.name)]
        elif isinstance(node, ast.ImportFrom) and node.module:
            if _is_forbidden(node.module):
                found.append(f"{name}: from {node.module} import ...")
            found += [
                f"{name}: from {node.module} import {a.name}"
                for a in node.names
                if (node.module, a.name) in FORBIDDEN_ATTRIBUTES
            ]
        elif isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and (node.value.id, node.attr) in (
                FORBIDDEN_ATTRIBUTES
            ):
                found.append(f"{name}: {node.value.id}.{node.attr}")
            if node.attr in FORBIDDEN_METHODS:
                found.append(f"{name}: .{node.attr}")
    return found


def test_only_net_package_can_do_network_io() -> None:
    violations: list[str] = []
    for path in sorted(PACKAGE_ROOT.rglob("*.py")):
        if ALLOWED_DIR in path.parents:
            continue
        relative = path.relative_to(PACKAGE_ROOT).as_posix()
        violations += violations_in(path.read_text(encoding="utf-8"), relative)
    assert violations == []


def test_detector_catches_the_patterns_it_claims_to() -> None:
    samples = {
        "import socket": 1,
        "import httpx": 1,
        "from urllib.request import urlopen": 1,
        "import dns.resolver": 1,
        "import subprocess": 1,
        "import asyncio\nasync def f():\n    await asyncio.open_connection('h', 1)": 1,
        "from asyncio import open_connection": 1,
        "async def f(loop):\n    await loop.create_connection(None, 'h', 1)": 1,
        "import os\nos.system('nmap')": 1,
        "import asyncio\nimport json": 0,
    }
    for source, expected in samples.items():
        assert len(violations_in(source, "sample")) == expected, source
