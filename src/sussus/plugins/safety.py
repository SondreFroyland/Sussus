"""Static check of Python plugin source before it is imported.

A Python plugin runs inside the scanner process, so nothing technical stops a
plugin file from opening its own socket and bypassing the scope guard. This
check refuses the known ways to do that:

- importing anything but a short list of harmless modules, and ``import a.b``,
  which binds the package ``a`` and with it every module ``a`` imported
  (``sussus.net...asyncio.open_connection``);
- private attributes (``_net``, ``_sys``) and attributes named after I/O
  modules or functions (``x.sys``, ``x.socket``, ``open_connection``), which
  is how one module reaches another through an allowed one;
- the built-ins and objects that reach around an import statement: ``eval``,
  frame and traceback attributes, pattern matching on attributes by name, and
  string annotations that a type checker would evaluate as code.

It guards against honest mistakes and careless third-party plugins; it is not
a sandbox against a determined author. Only load plugin directories you have
reviewed.
"""

# ponytail: a deny-list over an allow-list of imports, checked statically. Its
# ceiling is a new route nobody listed yet. Real isolation means running
# external plugins in a child process without network access, with the probe
# context proxied over a pipe; do that before loading plugins you have not read.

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
        "struct",
        "typing",
        "sussus.plugins.api",
    }
)
# cryptography parses certificates and keys and does no I/O. Its bindings
# (raw OpenSSL through CFFI) are not on this list.
CRYPTOGRAPHY = ("cryptography.x509", "cryptography.exceptions", "cryptography.hazmat.primitives")
DENIED_NAMES = frozenset(
    {
        "__builtins__",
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
# Attribute (and imported) names. Module names first: an allowed module that
# imported ``sys`` exposes it as ``module.sys``.
DENIED_ATTRIBUTES = frozenset(
    {
        "anyio",
        "asyncio",
        "backends",
        "binding",
        "bindings",
        "builtins",
        "cffi",
        "code",
        "concurrent",
        "ctypes",
        "gc",
        "h11",
        # not "http": it is the probe context's own request method; http.client
        # reaches sockets only through ".socket", which is refused
        "httpcore",
        "httpx",
        "importlib",
        "inspect",
        "io",
        "linecache",
        "marshal",
        "mmap",
        "modules",
        "multiprocessing",
        "net",
        "nt",
        "os",
        "pathlib",
        "pickle",
        "posix",
        "pty",
        "runpy",
        "select",
        "selectors",
        "shutil",
        "signal",
        "sniffio",
        "socket",
        "sqlite3",
        "ssl",
        "subprocess",
        "sussus",
        "sys",
        "tempfile",
        "threading",
        "types",
        "urllib",
        "weakref",
        # network, processes and name resolution, wherever they hang
        "connect_ex",
        "create_connection",
        "create_datagram_endpoint",
        "create_server",
        "create_subprocess_exec",
        "create_subprocess_shell",
        "fork",
        "getaddrinfo",
        "gethostbyname",
        "open_connection",
        "popen",
        "Popen",
        "posix_spawn",
        "sendto",
        "start_server",
        "system",
        # the raw backend behind the guarded context
        "backend",
        "http_transport",
        "open_tcp",
        # frames and code objects hold globals and builtins
        "ag_code",
        "ag_frame",
        "cr_code",
        "cr_frame",
        "f_back",
        "f_builtins",
        "f_code",
        "f_globals",
        "f_locals",
        "gi_code",
        "gi_frame",
        "tb_frame",
        "tb_next",
        # attribute access and code evaluation by string
        "ForwardRef",
        "evaluate_forward_ref",
        "get_annotations",
        "get_field",
        "get_type_hints",
        "get_value",
    }
)
ALLOWED_DUNDERS = frozenset({"__init__", "__name__", "__future__"})


def _module_allowed(module: str) -> bool:
    return (
        module in ALLOWED_IMPORTS
        or module == "cryptography"
        or any(module == p or module.startswith(p + ".") for p in CRYPTOGRAPHY)
    )


def _name_refused(name: str) -> bool:
    private = name.startswith("_") and name not in ALLOWED_DUNDERS
    return private or name in DENIED_ATTRIBUTES


def _string_annotations(annotation: ast.expr | None) -> list[ast.Constant]:
    """String constants in an annotation that a type checker would evaluate.

    ``Literal["x"]`` holds values, not types, so its strings are left alone.
    """
    if annotation is None:
        return []
    found: list[ast.Constant] = []
    stack: list[ast.AST] = [annotation]
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Subscript) and _is_literal(node.value):
            continue
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            found.append(node)
        stack.extend(ast.iter_child_nodes(node))
    return found


def _is_literal(node: ast.expr) -> bool:
    return (isinstance(node, ast.Name) and node.id == "Literal") or (
        isinstance(node, ast.Attribute) and node.attr == "Literal"
    )


def _annotations(node: ast.AST) -> list[ast.expr | None]:
    if isinstance(node, ast.AnnAssign):
        return [node.annotation]
    if isinstance(node, ast.arg):
        return [node.annotation]
    if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
        return [node.returns]
    return []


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
            for alias in node.names:
                if not _module_allowed(alias.name) or alias.name == "cryptography":
                    found.append(f"line {line}: import {alias.name}")
                elif "." in alias.name:
                    found.append(f"line {line}: import {alias.name} (use from ... import)")
        elif isinstance(node, ast.ImportFrom):
            module = "." * node.level + (node.module or "")
            if node.level or not _module_allowed(module):
                found.append(f"line {line}: from {module} import ...")
            found += [
                f"line {line}: from {module} import {alias.name}"
                for alias in node.names
                if _name_refused(alias.name)
            ]
        elif isinstance(node, ast.Name) and node.id in DENIED_NAMES:
            found.append(f"line {line}: use of {node.id}")
        elif isinstance(node, ast.Attribute) and _name_refused(node.attr):
            found.append(f"line {line}: access to {node.attr}")
        elif isinstance(node, ast.MatchClass):
            found += [
                f"line {line}: pattern on attribute {name}"
                for name in node.kwd_attrs
                if _name_refused(name)
            ]
        for annotation in _annotations(node):
            found += [
                f"line {c.lineno}: string annotation {c.value!r}"
                for c in _string_annotations(annotation)
            ]
    return found
