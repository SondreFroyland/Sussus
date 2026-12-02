"""Static check of Python plugin source before it is imported.

A Python plugin runs inside the scanner process, so nothing technical stops a
plugin file from opening its own socket and bypassing the scope guard. This
check refuses the obvious ways to do that: importing anything but a short
list of harmless modules, and the built-ins that reach around an import
statement. It guards against honest mistakes and careless third-party
plugins; it is not a sandbox against a determined author. Only load plugin
directories you have reviewed.
"""

from __future__ import annotations

import ast

ALLOWED_IMPORTS = frozenset(
    {
        "__future__",
        "base64",
        "binascii",
        "collections.abc",
        "dataclasses",
        "datetime",
        "enum",
        "hashlib",
        "ipaddress",
        "json",
        "math",
        "re",
        "string",
        "struct",
        "typing",
        "sussus.plugins.api",
    }
)
# cryptography parses certificates and keys; it does no I/O.
ALLOWED_PREFIXES = ("cryptography.",)
DENIED_NAMES = frozenset(
    {
        "__builtins__",
        "__import__",
        "breakpoint",
        "compile",
        "delattr",
        "eval",
        "exec",
        "exit",
        "getattr",
        "globals",
        "input",
        "locals",
        "open",
        "quit",
        "setattr",
        "vars",
    }
)
ALLOWED_DUNDERS = frozenset({"__init__", "__name__", "__future__"})


def _allowed(module: str) -> bool:
    return (
        module in ALLOWED_IMPORTS or module == "cryptography" or module.startswith(ALLOWED_PREFIXES)
    )


def plugin_violations(source: str, filename: str) -> list[str]:
    """Reasons the plugin source may not be loaded; empty when it is acceptable."""
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as exc:
        return [f"syntax error: {exc.msg} (line {exc.lineno})"]
    found: list[str] = []
    for node in ast.walk(tree):
        line = getattr(node, "lineno", 0)
        if isinstance(node, ast.Import):
            found += [
                f"line {line}: import {alias.name}"
                for alias in node.names
                if not _allowed(alias.name)
            ]
        elif isinstance(node, ast.ImportFrom):
            module = "." * node.level + (node.module or "")
            if node.level or not _allowed(module):
                found.append(f"line {line}: from {module} import ...")
        elif isinstance(node, ast.Name) and node.id in DENIED_NAMES:
            found.append(f"line {line}: use of {node.id}")
        elif isinstance(node, ast.Attribute) and (
            node.attr.startswith("__") and node.attr not in ALLOWED_DUNDERS
        ):
            found.append(f"line {line}: access to {node.attr}")
    return found
