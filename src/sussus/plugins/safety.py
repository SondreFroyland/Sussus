"""Static check of Python plugin source before it is imported.

A Python plugin runs inside the scanner process. Nothing stops code in that
process from opening its own socket, so an external Python plugin is only
loaded when the operator says it was reviewed (``--trust-plugin-code``) and
its file hash goes into the audit log. This check is the second line: it
refuses the known ways a plugin reaches past its API, so that honest mistakes
and careless third-party plugins are caught before review.

What it refuses:

- imports other than a fixed set of harmless modules, and ``import a.b``
  (it binds the package ``a`` and every module ``a`` imported);
- a name from a module that is not that module's public API (``__all__``) or
  is itself a module: ``from enum import bltns``, ``typing.operator``;
- using a module object as a value (``x = re``), which would hide it from the
  rule above;
- private and dunder names and attributes (``ctx._net``, ``__loader__``) and
  names of I/O modules or functions as attributes (``x.socket``, ``x.open``);
- what evaluates strings as code: ``eval`` and friends, ``type()`` with three
  arguments, metaclasses, class patterns, subclassing pydantic models, and
  string annotations outside ``Literal``.

It is not a sandbox against a determined author; the red-team notes in the
decision log (ARCHITECTURE.md section 17) list what it was tested against.
"""

# ponytail: real isolation means running external plugins in a child process
# without network access, with the probe context proxied over a pipe. Until
# then the trust flag is the control and this check is the lint.

from __future__ import annotations

import ast
import base64
import binascii
import collections.abc
import dataclasses
import datetime
import enum
import hashlib
import ipaddress
import json
import math
import re
import struct
import typing
from types import ModuleType

import cryptography
import cryptography.exceptions
import cryptography.hazmat.primitives
import cryptography.hazmat.primitives.asymmetric
import cryptography.hazmat.primitives.asymmetric.dsa
import cryptography.hazmat.primitives.asymmetric.ec
import cryptography.hazmat.primitives.asymmetric.ed448
import cryptography.hazmat.primitives.asymmetric.ed25519
import cryptography.hazmat.primitives.asymmetric.padding
import cryptography.hazmat.primitives.asymmetric.rsa
import cryptography.hazmat.primitives.hashes
import cryptography.x509
import cryptography.x509.oid
from pydantic import BaseModel

from sussus.plugins import api

# The modules a plugin may import, by dotted name. cryptography parses
# certificates and keys and does no I/O; its bindings (raw OpenSSL) are not here.
MODULES: typing.Final[dict[str, ModuleType]] = {
    "__future__": typing.cast(ModuleType, None),  # only "from __future__ import annotations"
    "base64": base64,
    "binascii": binascii,
    "collections.abc": collections.abc,
    "dataclasses": dataclasses,
    "datetime": datetime,
    "enum": enum,
    "hashlib": hashlib,
    "ipaddress": ipaddress,
    "json": json,
    "math": math,
    "re": re,
    "struct": struct,
    "typing": typing,
    "sussus.plugins.api": api,
    "cryptography": cryptography,
    "cryptography.exceptions": cryptography.exceptions,
    "cryptography.hazmat.primitives": cryptography.hazmat.primitives,
    "cryptography.hazmat.primitives.asymmetric": cryptography.hazmat.primitives.asymmetric,
    "cryptography.hazmat.primitives.asymmetric.dsa": cryptography.hazmat.primitives.asymmetric.dsa,
    "cryptography.hazmat.primitives.asymmetric.ec": cryptography.hazmat.primitives.asymmetric.ec,
    "cryptography.hazmat.primitives.asymmetric.ed448": (
        cryptography.hazmat.primitives.asymmetric.ed448
    ),
    "cryptography.hazmat.primitives.asymmetric.ed25519": (
        cryptography.hazmat.primitives.asymmetric.ed25519
    ),
    "cryptography.hazmat.primitives.asymmetric.padding": (
        cryptography.hazmat.primitives.asymmetric.padding
    ),
    "cryptography.hazmat.primitives.asymmetric.rsa": cryptography.hazmat.primitives.asymmetric.rsa,
    "cryptography.hazmat.primitives.hashes": cryptography.hazmat.primitives.hashes,
    "cryptography.x509": cryptography.x509,
    "cryptography.x509.oid": cryptography.x509.oid,
}
_MODULE_NAMES = {id(m): name for name, m in MODULES.items() if m is not None}

DENIED_NAMES = frozenset(
    {
        "__import__",
        "breakpoint",
        "compile",
        "copyright",
        "credits",
        "delattr",
        "eval",
        "exec",
        "exit",
        "getattr",
        "globals",
        "help",
        "input",
        "license",
        "locals",
        "open",
        "quit",
        "setattr",
        "vars",
    }
)
# Refused as attributes of anything, whatever the receiver turns out to be.
DENIED_ATTRIBUTES = DENIED_NAMES | frozenset(
    {
        # modules, under their usual and private-alias names
        "asyncio",
        "bltns",
        "builtins",
        "codecs",
        "ctypes",
        "importlib",
        "inspect",
        "io",
        "modules",
        "net",
        "operator",
        "os",
        "pathlib",
        "posix",
        "nt",
        "shutil",
        "socket",
        "ssl",
        "subprocess",
        "sussus",
        "sys",
        "types",
        # network, processes and name resolution, wherever they hang
        "create_connection",
        "create_subprocess_exec",
        "create_subprocess_shell",
        "getaddrinfo",
        "open_connection",
        "popen",
        "Popen",
        "system",
        # the raw backend behind the guarded context
        "backend",
        "http_transport",
        "open_tcp",
        "resolve",
        # frames, code objects and loaders: code and globals by another route
        "ag_frame",
        "co_consts",
        "cr_frame",
        "f_back",
        "f_builtins",
        "f_globals",
        "f_locals",
        "get_data",
        "gi_frame",
        "load_module",
        "loader",
        "set_data",
        "source_to_code",
        "tb_frame",
        # attribute access and code evaluation by string
        "attrgetter",
        "methodcaller",
        "ForwardRef",
        "FunctionType",
        "CodeType",
        "get_type_hints",
        "get_field",
    }
)
ALLOWED_DUNDERS = frozenset({"__init__", "__name__", "__future__", "__all__"})


def _refused_name(name: str) -> bool:
    private = name.startswith("_") and name not in ALLOWED_DUNDERS
    return private or name in DENIED_ATTRIBUTES


def _member(module: ModuleType, name: str) -> tuple[object, str]:
    """What ``module.name`` is, and why a plugin may not use it ("" when it may)."""
    dotted = f"{_MODULE_NAMES[id(module)]}.{name}"
    if dotted in MODULES:
        return MODULES[dotted], ""
    if name.startswith("_"):
        return None, f"{dotted} is private"
    # re.compile is a regex, not the builtin: only the other names count here.
    if name in DENIED_ATTRIBUTES - DENIED_NAMES:
        return None, f"{dotted} is refused"
    if not hasattr(module, name):
        return None, f"{dotted} does not exist"
    value = getattr(module, name)
    if isinstance(value, ModuleType):
        return None, f"{dotted} is a module that is not on the list"
    public = getattr(module, "__all__", None)
    if public is not None and name not in public:
        return None, f"{dotted} is not public API of {_MODULE_NAMES[id(module)]}"
    return value, ""


class _Checker:
    def __init__(self, tree: ast.Module) -> None:
        self.found: list[str] = []
        self.bound: dict[str, object] = {}  # local name -> module or member it was imported as
        self.parents = {
            child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)
        }

    def refuse(self, node: ast.AST, reason: str) -> None:
        self.found.append(f"line {getattr(node, 'lineno', 0)}: {reason}")

    def resolve(self, node: ast.expr) -> object:
        """The imported object an expression names, through modules only; None otherwise."""
        if isinstance(node, ast.Name):
            return self.bound.get(node.id)
        if isinstance(node, ast.Attribute):
            base = self.resolve(node.value)
            if isinstance(base, ModuleType):
                return _member(base, node.attr)[0]
        return None

    def imports(self, node: ast.Import | ast.ImportFrom) -> None:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in MODULES or alias.name == "__future__":
                    self.refuse(node, f"import {alias.name}")
                elif "." in alias.name or alias.name == "cryptography":
                    self.refuse(node, f"import {alias.name} (use from {alias.name} import ...)")
                else:
                    self.bound[alias.asname or alias.name] = MODULES[alias.name]
            return
        module = "." * node.level + (node.module or "")
        if node.level or module not in MODULES:
            self.refuse(node, f"from {module} import ...")
            return
        if module == "__future__":
            return
        for alias in node.names:
            value, why = _member(MODULES[module], alias.name)
            if why:
                self.refuse(node, f"from {module} import {alias.name}: {why}")
            else:
                # Bound under the name it is used by: "Annotated as Literal" is
                # Annotated, so the Literal exemption does not apply to it.
                self.bound[alias.asname or alias.name] = value

    def name(self, node: ast.Name) -> None:
        # Dunder names (__loader__, __spec__, __builtins__, __annotations__)
        # reach the import machinery; the plugin's own _private names do not.
        dunder = node.id.startswith("__") and node.id not in ALLOWED_DUNDERS
        if dunder or node.id in DENIED_NAMES:
            self.refuse(node, f"use of {node.id}")
        elif isinstance(self.bound.get(node.id), ModuleType):
            parent = self.parents.get(node)
            if not (isinstance(parent, ast.Attribute) and parent.value is node):
                self.refuse(node, f"module {node.id} used as a value")

    def attribute(self, node: ast.Attribute) -> None:
        base = self.resolve(node.value)
        if isinstance(base, ModuleType):
            why = _member(base, node.attr)[1]
            if why:
                self.refuse(node, why)
        elif _refused_name(node.attr):
            self.refuse(node, f"access to {node.attr}")

    def class_def(self, node: ast.ClassDef) -> None:
        if node.keywords:
            self.refuse(node, f"class {node.name}: metaclass or class keywords")
        for base in node.bases:
            value = self.resolve(base)
            if isinstance(value, type) and issubclass(value, BaseModel):
                # pydantic evaluates the string annotations of a model as code.
                self.refuse(node, f"class {node.name} subclasses a pydantic model")

    def annotation(self, annotation: ast.expr | None) -> None:
        stack: list[ast.AST] = [] if annotation is None else [annotation]
        while stack:
            node = stack.pop()
            if isinstance(node, ast.Subscript) and self.resolve(node.value) is typing.Literal:
                continue  # Literal["GET"] holds values, not types
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                self.refuse(node, f"string annotation {node.value!r}")
            stack.extend(ast.iter_child_nodes(node))

    def check(self, tree: ast.Module) -> list[str]:
        nodes = list(ast.walk(tree))
        for node in nodes:  # imports first: a name may be used above its import
            if isinstance(node, ast.Import | ast.ImportFrom):
                self.imports(node)
        for node in nodes:
            if isinstance(node, ast.Name):
                self.name(node)
            elif isinstance(node, ast.Attribute):
                self.attribute(node)
            elif isinstance(node, ast.ClassDef):
                self.class_def(node)
            elif isinstance(node, ast.MatchClass):
                self.refuse(node, "class patterns read attributes by name")
            elif isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and func.id == "type" and len(node.args) != 1:
                    self.refuse(node, "type() with more than one argument builds a class")
            if isinstance(node, ast.AnnAssign | ast.arg):
                self.annotation(node.annotation)
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                self.annotation(node.returns)
        return self.found


def plugin_violations(source: str, filename: str) -> list[str]:
    """Reasons the plugin source may not be loaded; empty when it is acceptable."""
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as exc:
        return [f"syntax error: {exc.msg} (line {exc.lineno})"]
    return _Checker(tree).check(tree)
