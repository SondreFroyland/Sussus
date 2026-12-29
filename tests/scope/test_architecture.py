"""Only ``sussus.net`` may contain code that can send traffic or start a process.

This keeps the scope guard meaningful: if the primitives are not reachable
anywhere else, nothing else can bypass the guard by accident.

The check is an allow-list, not a deny-list. A module outside ``sussus.net``
may import exactly the modules named in ``ALLOWED_MODULES``; everything else,
including any new dependency, fails until someone adds it here on purpose.
The primitives that live inside allowed modules (``asyncio``, ``os``, ...) are
denied by name on any receiver, so an alias does not hide them.

``sussus.net`` itself is not a way around this: other packages import named
symbols from it (``NET_NAMES``), never its modules, and only a composition
root may name a backend. A backend stays denied when it is imported back out
of the composition root.

Limits: this reads the AST. ``getattr`` with a computed name and similar
deliberate obfuscation is not caught; the goal is to stop honest mistakes.
A function that returns a backend, or ``dataclasses.replace`` on an Nmap
command, is not seen either: the barrier for those is ``GuardedNet``.
"""

from __future__ import annotations

import ast
import functools
import importlib
import importlib.util
import re
from collections.abc import Mapping
from pathlib import Path
from types import ModuleType
from typing import Final

import pytest

import sussus

PACKAGE_ROOT = Path(sussus.__file__).parent
NET_DIR = PACKAGE_ROOT / "net"
NET_PACKAGE: Final = "sussus.net"

# Exact dotted names: "logging" does not admit "logging.handlers" and
# "asyncio" does not admit "asyncio.streams". Adding a line is a reviewed
# decision that the module cannot open a socket or start a process.
ALLOWED_MODULES: Final = frozenset(
    {
        "__future__",
        "ast",
        "asyncio",
        "base64",
        # Hex and base64 codecs; the plugin import check hands it to plugins.
        "binascii",
        "bisect",
        "collections.abc",
        "contextlib",
        "contextvars",
        "cryptography",
        # Certificate parsing for the TLS checks (no I/O).
        "cryptography.exceptions",
        "cryptography.hazmat.primitives",
        "cryptography.hazmat.primitives.hashes",
        "cryptography.hazmat.primitives.asymmetric",
        "cryptography.hazmat.primitives.asymmetric.dsa",
        "cryptography.hazmat.primitives.asymmetric.ec",
        "cryptography.hazmat.primitives.asymmetric.ed25519",
        "cryptography.hazmat.primitives.asymmetric.ed448",
        "cryptography.hazmat.primitives.asymmetric.padding",
        "cryptography.hazmat.primitives.asymmetric.rsa",
        "cryptography.x509",
        "cryptography.x509.oid",
        "csv",
        "dataclasses",
        "datetime",
        "defusedxml.ElementTree",
        "defusedxml.common",
        "enum",
        "errno",
        "fcntl",
        "functools",
        "getpass",
        "gzip",
        "hashlib",
        "hmac",
        # html.escape (sussus.web.intrusive): pure string functions.
        "html",
        # The crawler's HTML reader (sussus.web.html): a pure tokenizer, no I/O.
        "html.parser",
        "io",
        "ipaddress",
        # The HTML report: templates are package files read through PackageLoader
        # (which refuses ".." in names); rendering opens no socket or process.
        "jinja2",
        "json",
        "logging",
        # Canonical's Ubuntu tarball (sussus.vulndb.sources.distro): decompression only.
        "lzma",
        "math",
        "msvcrt",
        "os",
        "pathlib",
        "pydantic",
        "re",
        "secrets",
        "shutil",
        "signal",
        "sqlite3",
        "string",
        "structlog",
        "structlog.dev",
        "structlog.processors",
        "struct",
        "sys",
        # Reads members of the Ubuntu tarball in memory; nothing is extracted to disk.
        "tarfile",
        "threading",
        "time",
        "typer",
        "types",
        "typing",
        "unicodedata",
        "urllib.parse",
        "uuid",
        "xml.etree.ElementTree",
        "yaml",
        "yaml.constructor",
        "zipfile",
        "zlib",
    }
)
# Allowed modules that exist on one platform only. Where one is missing its
# attributes cannot be inspected, and code using it cannot run there either.
PLATFORM_ONLY_MODULES: Final = frozenset({"fcntl", "msvcrt"})

# What other packages may import from ``sussus.net``, name by name. The
# modules themselves are never importable from outside: a module object would
# hand out ``backend.socket`` or ``http.httpx``.
NET_NAMES: Final[Mapping[str, frozenset[str]]] = {
    # Frozen value types, used as annotations. Building one outside
    # ``sussus.net`` is flagged separately (see NET_NAMES_NOT_TO_CONSTRUCT).
    "sussus.net.backend": frozenset({"NmapCommand"}),
    # The web stage drives the contained browser (no network of its own; every
    # request goes through GuardedHttpClient). The executable comes from the
    # composition root's find_browser only.
    "sussus.net.browser": frozenset({"BrowserInfo", "BrowserSession"}),
    "sussus.net.guarded": frozenset({"GuardedNet", "UnresolvableHostError"}),
    "sussus.net.local": frozenset({"local_addresses"}),
    # Checks talk HTTP through the guarded client; these are its types (and the
    # exception classes it raises when a server gives no usable answer, with a
    # pure function that tells one kind of them).
    "sussus.net.http": frozenset(
        {
            "GuardedHttpClient",
            "HttpResult",
            "TRANSPORT_ERRORS",
            "redirect_target",  # reads a Location, sends nothing
            "unreadable_header",
        }
    ),
    # Web level "full": the form value types and the refusal. The submitter
    # itself is the composition root's (below); sussus.web.submit sees it as
    # its own Submitter protocol. method_override is a pure function, shared so
    # that the web stage and the submitter refuse the same overrides.
    "sussus.net.forms": frozenset({"FormField", "FormRefusedError", "FormSpec", "method_override"}),
    # MAX_READ: the replay session applies the live session's read-size rule.
    "sussus.net.session": frozenset({"MAX_READ", "TlsResult", "TcpSession"}),
    # Authenticated SSH: the credential loaders read local files only (key,
    # agent fingerprint, password); the session can run table commands only.
    # GuardedSsh, which logs in, is the composition root's (below).
    "sussus.net.ssh": frozenset(
        {
            "REASONS",
            "CommandOutput",
            "KnownHosts",
            "SshAuth",
            "SshCredentialError",
            "SshFailure",
            "SshSession",
            "agent_credential",
            "load_key_file",
            "password_credential",
        }
    ),
    # The db-sync client reaches a fixed list of public data hosts with GET
    # only; it cannot be pointed at a scan target.
    "sussus.net.sync_client": frozenset(
        {"Download", "SyncClient", "SyncHttpError", "SyncNotModified", "SyncResponse"}
    ),
    "sussus.net.nmap": frozenset(
        {
            "DISCOVERY_TCP_PORTS",
            "MAX_RETRIES",
            "UDP_PORTS",
            "NmapInfo",
            "NmapOptionError",
            "build_command",
        }
    ),
}
# A backend performs I/O for any permit it is handed, without rate limit or
# audit. Only the place that wires the application together may name one.
COMPOSITION_ROOTS: Final = frozenset({"sussus.cli.main", "sussus.service.scan"})
COMPOSITION_ROOT_NET_NAMES: Final[Mapping[str, frozenset[str]]] = {
    "sussus.net.backend": frozenset({"DryRunBackend", "LiveBackend"}),
}
# Not backends, but still for the composition root only: ``find_nmap`` starts
# a process ("nmap --version") to learn what is installed, and ``list_top_ports`` one
# without a target, to learn which ports "top-1000" is.
COMPOSITION_ROOT_FUNCTIONS: Final[Mapping[str, frozenset[str]]] = {
    "sussus.net.nmap": frozenset({"find_nmap", "list_top_ports"}),
    # The web UI's listener (127.0.0.1 only) and the browser launcher: started
    # by the CLI, never by code that handles requests.
    "sussus.net.ui_server": frozenset({"UiServer", "open_browser"}),
    # find_browser starts "unshare ... true" to test the empty network namespace.
    "sussus.net.browser": frozenset({"BrowserUnavailableError", "find_browser"}),
    # The callback listener of the intrusive web probes: a socket that listens.
    # The web stage gets only a factory typed with sussus.web.intrusive.Callback.
    "sussus.net.callback": frozenset({"CallbackPool"}),
    # The only sender of POST (web level "full", with a submission permit).
    "sussus.net.forms": frozenset({"GuardedFormSubmitter"}),
    # The only thing that logs in (one LoginPermit per host per scan).
    "sussus.net.ssh": frozenset({"GuardedSsh"}),
    # Scheduled scans (docs/scheduled-scans.md): a toast on the owner's Windows desktop
    # (powershell.exe, fixed script) and the Task Scheduler entry (schtasks.exe /Create).
    # Local processes only, never toward a target; service.schedule gets the notifier
    # as a callable from the CLI.
    "sussus.net.desktop": frozenset(
        {
            "desktop_notice",
            "on_wsl",
            "register_task",
            "shell_line",
            "task_arguments",
            "windows_line",
        }
    ),
}
# ``NmapCommand`` names the executable to start and ``build_command`` copies
# that path from ``NmapInfo``, so both must come out of ``sussus.net`` only.
# Matched by class name on any callee: a re-export is still the same class.
NET_NAMES_NOT_TO_CONSTRUCT: Final = frozenset({"NmapCommand", "NmapInfo", "BrowserInfo"})
# Denied by name everywhere except in the import from ``sussus.net`` itself:
# a backend imported back out of a composition root is still a backend.
BACKEND_NAMES: Final = frozenset(
    name for names in COMPOSITION_ROOT_NET_NAMES.values() for name in names
)

# Denied as an attribute of anything and as a name imported from anything.
DENIED_NAMES: Final = frozenset(
    {
        # GuardedHttpClient's form POST: called by sussus.net.forms only, with a
        # submission permit (web level "full").
        "_submit_form",
        # asyncio module level
        "open_connection",
        "open_unix_connection",
        "start_server",
        "start_unix_server",
        "create_subprocess_exec",
        "create_subprocess_shell",
        # event loop methods: any code can get a loop from the allowed asyncio
        "create_connection",
        "create_unix_connection",
        "create_datagram_endpoint",
        "create_server",
        "create_unix_server",
        "connect_accepted_socket",
        "getaddrinfo",
        "getnameinfo",
        "start_tls",
        "subprocess_exec",
        "subprocess_shell",
        # name resolution and datagrams on a socket object
        "gethostbyname",
        "gethostbyname_ex",
        "gethostbyaddr",
        "connect_ex",
        "sendto",
        # os and subprocess
        "system",
        "popen",
        "Popen",
        "startfile",
        "spawn",
        "fork",
        "forkpty",
        "posix_spawn",
        "posix_spawnp",
        # uuid.getnode (and uuid1 through it) may run ifconfig/ip/arp
        "getnode",
        "uuid1",
        # sqlite3 can load a shared library, which is ctypes by another name
        "enable_load_extension",
        "load_extension",
        # yaml loaders that build arbitrary objects, i.e. call anything
        "unsafe_load",
        "unsafe_load_all",
        "UnsafeLoader",
        "CUnsafeLoader",
        "UnsafeConstructor",
        # the Full* family refuses to call, but still returns any object by name
        "full_load",
        "full_load_all",
        "FullLoader",
        "CFullLoader",
        "FullConstructor",
        # dynamic import and the ways around an import statement
        "__import__",
        "import_module",
        # pydantic type that imports whatever dotted path it validates
        "ImportString",
        "PyObject",  # its pydantic 1 name, which pydantic 2 still serves
        "__globals__",
        "__builtins__",
        # the raw backend behind GuardedNet, and what only a backend offers
        "backend",
        "_backend",
        "open_tcp",
        "http_transport",
    }
)
# os.exec*/os.spawn* families and loop.sock_*. Used with fullmatch, so
# sqlite's "execute" is not hit.
DENIED_NAME_PATTERN: Final = re.compile(r"(exec|spawn)[lv]p?e?|sock_\w+")
# Too generic to deny on every receiver; denied on the module that owns them.
DENIED_QUALIFIED: Final = frozenset(
    {
        "sys.modules",  # every loaded module, socket included
        "typer.launch",  # opens a URL or a program
        "yaml.Loader",  # the unsafe loader under its historical names
        "yaml.CLoader",
        "yaml.constructor.Constructor",
    }
)
# "__builtins__" as a bare name is a dict or a module holding __import__.
DENIED_BUILTINS: Final = frozenset({"__builtins__", "__import__", "eval", "exec"})


def _is_net(dotted: str) -> bool:
    return dotted == NET_PACKAGE or dotted.startswith(NET_PACKAGE + ".")


def _is_ours(dotted: str) -> bool:
    return dotted == "sussus" or dotted.startswith("sussus.")


def _is_allowed_module(dotted: str) -> bool:
    if _is_ours(dotted):
        # Our own modules are scanned themselves; only the net package is special.
        return not _is_net(dotted)
    return dotted in ALLOWED_MODULES


def _leads_to_allowed_module(dotted: str) -> bool:
    """True for a package that is only the parent of an allowed module ("xml.etree")."""
    return any(allowed.startswith(dotted + ".") for allowed in ALLOWED_MODULES)


def _is_denied_name(name: str) -> bool:
    return (
        name in DENIED_NAMES
        or name in BACKEND_NAMES
        or DENIED_NAME_PATTERN.fullmatch(name) is not None
    )


@functools.cache
def _module_behind(parent: str, attribute: str) -> str | None:
    """Real name of the module that ``parent.attribute`` is, or None if it is not a module.

    Asks the interpreter instead of keeping a list: a re-export such as
    ``shutil.os`` and a submodule such as ``asyncio.streams`` are both found.
    ``parent`` is always an allowed module or the parent package of one, so
    importing it here does nothing the package does not already do.
    """
    try:
        module = importlib.import_module(parent)
    except ModuleNotFoundError:
        if parent in PLATFORM_ONLY_MODULES:
            return None
        raise
    value = vars(module).get(attribute)
    if isinstance(value, ModuleType):
        return value.__name__
    try:
        spec = importlib.util.find_spec(f"{parent}.{attribute}")
    except (ImportError, ValueError):
        return None  # parent is a plain module, not a package
    return None if spec is None else f"{parent}.{attribute}"


@functools.cache
def _backend_classes() -> tuple[type, ...]:
    return tuple(
        vars(importlib.import_module(module))[name]
        for module, names in sorted(COMPOSITION_ROOT_NET_NAMES.items())
        for name in sorted(names)
    )


def _is_backend(parent: str, attribute: str) -> bool:
    """True if ``parent.attribute`` is a backend class or instance, whatever its name.

    BACKEND_NAMES alone would miss ``import LiveBackend as Live`` in a
    composition root followed by ``from sussus.cli.main import Live`` elsewhere.
    """
    value = vars(importlib.import_module(parent)).get(attribute)
    backends = _backend_classes()
    if isinstance(value, type):
        return issubclass(value, backends)
    return isinstance(value, backends)


def _step(parent: str, attribute: str) -> tuple[str | None, str | None]:
    """Check ``parent.attribute`` where ``parent`` is a module.

    Returns the module that was reached (None if it is not a module or not
    allowed) and the reason the step is forbidden (None if it is fine).
    """
    qualified = f"{parent}.{attribute}"
    if qualified in DENIED_QUALIFIED:
        return None, f"{qualified} is not allowed outside {NET_PACKAGE}"
    try:
        target = _module_behind(parent, attribute)
    except ImportError:
        # Fail closed: what cannot be inspected is not assumed to be harmless.
        return None, f"{qualified} cannot be checked: {parent} does not import"
    if target is None:
        if not _is_allowed_module(parent):
            return None, f"{qualified}: {parent} is not on the allow-list"
        if _is_ours(parent) and _is_backend(parent, attribute):
            return None, f"{qualified} is a backend of {NET_PACKAGE} under another name"
        return None, None
    if _is_net(target):
        return None, f"{qualified} is the module {target}; import names from it instead"
    if qualified in ALLOWED_MODULES:
        return qualified, None
    if _is_allowed_module(target) or _leads_to_allowed_module(target):
        return target, None
    return None, f"{qualified} is the module {target}, which is not on the allow-list"


class _Scan:
    """Collects the violations of one source file."""

    def __init__(self, name: str) -> None:
        self.name = name
        parts = name.removesuffix(".py").split("/")
        is_package = parts[-1] == "__init__"
        self.module = ".".join(["sussus", *(parts[:-1] if is_package else parts)])
        self.package = self.module if is_package else self.module.rpartition(".")[0]
        self.found: list[str] = []
        # Local name -> module it is bound to. Only allowed modules get in.
        self.modules: dict[str, str] = {}
        # Local name -> "<module>.<name>" for names imported from net, and for the
        # value types of NET_NAMES_NOT_TO_CONSTRUCT imported from anywhere.
        self.net_names: dict[str, str] = {}

    def _flag(self, what: str) -> None:
        self.found.append(f"{self.name}: {what}")

    def run(self, source: str) -> list[str]:
        nodes = list(ast.walk(ast.parse(source)))
        # Imports first: an import inside a function may follow its use in the file.
        for node in nodes:
            if isinstance(node, ast.Import):
                self._import(node)
            elif isinstance(node, ast.ImportFrom):
                self._import_from(node)
        self._follow_assignments(nodes)
        for node in nodes:
            if isinstance(node, ast.Attribute):
                self._attribute(node.value, node.attr)
            elif isinstance(node, ast.Name):
                if node.id in DENIED_BUILTINS:
                    self._flag(f"{node.id}()")
            elif isinstance(node, ast.Call):
                self._call(node)
        return self.found

    def _import(self, node: ast.Import) -> None:
        for alias in node.names:
            if not _is_allowed_module(alias.name):
                self._flag(f"import {alias.name}")
            elif alias.asname is not None:
                self.modules[alias.asname] = alias.name
            else:
                # "import a.b" binds "a"; later steps from it are checked one by one.
                top = alias.name.partition(".")[0]
                self.modules[top] = top

    def _absolute(self, node: ast.ImportFrom) -> str | None:
        if node.level == 0:
            return node.module or ""
        package = self.package.split(".")
        if node.level > len(package):
            return None
        base = package[: len(package) - (node.level - 1)]
        return ".".join([*base, node.module] if node.module else base)

    def _import_from(self, node: ast.ImportFrom) -> None:
        module = self._absolute(node)
        if module is None:
            self._flag(f"relative import leaves the package: {'.' * node.level}{node.module or ''}")
        elif _is_net(module):
            self._import_from_net(module, node.names)
        elif not _is_allowed_module(module):
            self._flag(f"from {module} import ...")
        else:
            for alias in node.names:
                if alias.name == "*" or _is_denied_name(alias.name):
                    self._flag(f"from {module} import {alias.name}")
                    continue
                if alias.name in NET_NAMES_NOT_TO_CONSTRUCT:
                    # A re-export: remember it so "import ... as C; C(...)" is seen.
                    self.net_names[alias.asname or alias.name] = f"{module}.{alias.name}"
                target, reason = _step(module, alias.name)
                if reason is not None:
                    self._flag(f"from {module} import {alias.name} ({reason})")
                elif target is not None:
                    self.modules[alias.asname or alias.name] = target

    def _import_from_net(self, module: str, names: list[ast.alias]) -> None:
        allowed = NET_NAMES.get(module, frozenset())
        if self.module in COMPOSITION_ROOTS:
            allowed |= COMPOSITION_ROOT_NET_NAMES.get(module, frozenset())
            allowed |= COMPOSITION_ROOT_FUNCTIONS.get(module, frozenset())
        for alias in names:
            if alias.name in allowed:
                self.net_names[alias.asname or alias.name] = f"{module}.{alias.name}"
            elif alias.name in COMPOSITION_ROOT_NET_NAMES.get(module, frozenset()):
                roots = ", ".join(sorted(COMPOSITION_ROOTS))
                self._flag(f"from {module} import {alias.name} (only allowed in: {roots})")
            else:
                self._flag(f"from {module} import {alias.name} (not offered outside {NET_PACKAGE})")

    def _follow_assignments(self, nodes: list[ast.AST]) -> None:
        """Treat ``lg = logging`` like ``import logging as lg``.

        The annotated form and the walrus bind the same way and are followed too.
        """
        changed = True
        while changed:  # until stable: "a = logging" may follow "b = a" in the file
            changed = False
            for node in nodes:
                targets: list[ast.expr]
                if isinstance(node, ast.Assign):
                    targets = node.targets
                elif isinstance(node, ast.AnnAssign | ast.NamedExpr):
                    targets = [node.target]
                else:
                    continue
                if node.value is None:  # "x: int" declares a name and binds nothing
                    continue
                module = self._module_of(node.value)
                for target in targets:
                    if (
                        module is not None
                        and isinstance(target, ast.Name)
                        and target.id not in self.modules
                    ):
                        self.modules[target.id] = module
                        changed = True

    def _module_of(self, expression: ast.expr) -> str | None:
        """The module an expression statically denotes, if any."""
        if isinstance(expression, ast.Name):
            return self.modules.get(expression.id)
        if isinstance(expression, ast.Attribute):
            parent = self._module_of(expression.value)
            if parent is not None:
                return _step(parent, expression.attr)[0]
        return None

    def _attribute(self, receiver: ast.expr, attribute: str) -> None:
        if _is_denied_name(attribute):
            self._flag(f".{attribute}")
            return
        parent = self._module_of(receiver)
        if parent is not None:
            reason = _step(parent, attribute)[1]
            if reason is not None:
                self._flag(reason)

    def _call(self, node: ast.Call) -> None:
        if isinstance(node.func, ast.Attribute):
            # "module.NmapCommand(...)": the receiver does not change the class.
            if node.func.attr in NET_NAMES_NOT_TO_CONSTRUCT:
                self._flag(f".{node.func.attr}(...) built outside {NET_PACKAGE}")
            return
        if not isinstance(node.func, ast.Name):
            return
        # Through the import alias if there is one, else the bare name: fail closed.
        called = self.net_names.get(node.func.id, node.func.id).rpartition(".")[2]
        if called in NET_NAMES_NOT_TO_CONSTRUCT:
            self._flag(f"{node.func.id}(...) built outside {NET_PACKAGE}")
        # getattr with a literal name is an attribute access by another spelling.
        if (
            node.func.id == "getattr"
            and len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
        ):
            self._attribute(node.args[0], node.args[1].value)


def violations_in(source: str, name: str) -> list[str]:
    """Violations in ``source``; ``name`` is its path relative to the package root."""
    return _Scan(name).run(source)


def _scanned_files() -> dict[str, Path]:
    return {
        path.relative_to(PACKAGE_ROOT).as_posix(): path
        for path in sorted(PACKAGE_ROOT.rglob("*.py"))
        if NET_DIR not in path.parents
    }


# Deliberate exceptions, each one line. The plugin loader must import plugin
# files by path; it registers them in sys.modules so dataclasses in a plugin
# work. External Python plugins are checked by sussus.plugins.safety first.
EXCEPTIONS: Final[Mapping[str, frozenset[str]]] = {
    "plugins/loader.py": frozenset(
        {
            "plugins/loader.py: import importlib.util",
            "plugins/loader.py: sys.modules is not allowed outside sussus.net",
        }
    ),
}


def test_only_net_package_can_send_traffic_or_start_a_process() -> None:
    violations: list[str] = []
    for relative, path in _scanned_files().items():
        allowed = EXCEPTIONS.get(relative, frozenset())
        violations += [
            v for v in violations_in(path.read_text(encoding="utf-8"), relative) if v not in allowed
        ]
    assert violations == [], (
        "only sussus.net may open sockets, resolve names or start processes; go through "
        "GuardedNet / GuardedHttpClient. A new harmless import needs a deliberate line in "
        "ALLOWED_MODULES."
    )


def test_the_scan_covers_the_package_and_the_composition_roots_exist() -> None:
    # A wrong root directory would make the scan above pass on nothing.
    scanned = {_Scan(relative).module for relative in _scanned_files()}
    assert {"sussus.scope.guard", "sussus.scan.plan", "sussus.audit.log"} <= scanned
    assert not any(_is_net(module) for module in scanned)
    # A root that no longer exists is a permission nobody is looking at.
    assert scanned >= COMPOSITION_ROOTS


def test_comparing_stored_scans_names_nothing_from_net() -> None:
    """``sussus watch`` reads two local databases (docs/new-cves.md section 8): it has no
    scope guard and no confirmation, so it may not even name what could contact a host."""
    files = [n for n in _scanned_files() if n.startswith("watch/") or n == "service/watch.py"]
    assert len(files) >= 5
    for name in files:
        tree = ast.parse((PACKAGE_ROOT / name).read_text(encoding="utf-8"))
        modules = {
            alias.name if isinstance(node, ast.Import) else f"{node.module}.{alias.name}"
            for node in ast.walk(tree)
            if isinstance(node, ast.Import | ast.ImportFrom)
            for alias in node.names
        }
        assert not any(_is_net(module) for module in modules), name


def _offered_net_names() -> list[tuple[str, str]]:
    return sorted(
        (module, name)
        for offered in (NET_NAMES, COMPOSITION_ROOT_NET_NAMES)
        for module, names in offered.items()
        for name in names
    )


@pytest.mark.parametrize(("module", "name"), _offered_net_names())
def test_names_offered_by_net_are_its_own_and_not_raw_primitives(module: str, name: str) -> None:
    # Guards the allow-list itself: "httpx" or "socket" must never be added to
    # NET_NAMES, and a renamed symbol must not linger as a stale permission.
    assert _is_net(module)
    value = vars(importlib.import_module(module))[name]
    assert not isinstance(value, ModuleType)
    origin = getattr(value, "__module__", None)
    if origin is None:
        assert isinstance(value, bool | int | float | str | bytes | tuple | frozenset)
    else:
        assert origin == module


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


FORBIDDEN = [
    # the form POST: only through GuardedFormSubmitter, built by a composition root
    "async def f(http, permit):\n    return await http._submit_form('http://a/', b'', permit)",
    "from sussus.net.forms import GuardedFormSubmitter",
    "from sussus.net import forms",
    # --- modules that are not on the allow-list ---
    "import ssl",
    "import httpcore\nhttpcore.request('GET', 'http://192.0.2.1/')",
    "import anyio\nasync def f():\n    await anyio.connect_tcp('192.0.2.1', 80)",
    "import requests",
    "import aiohttp",
    "import urllib3",
    "import paramiko",
    "import psutil",
    "import xmlrpc.client",
    "from urllib.robotparser import RobotFileParser",
    "import imaplib",
    "import poplib",
    "import smtplib",
    "import ftplib",
    "import socketserver",
    "import http.server",
    "import webbrowser",
    "import _socket",
    "import multiprocessing",
    "from concurrent.futures import ProcessPoolExecutor",
    "import pty",
    "import ctypes",
    "import importlib\ns = importlib.import_module('socket')",
    "import builtins",
    "import some_new_dependency",
    # Harmless, but still not allowed until someone adds it on purpose.
    "from http import HTTPStatus",
    "import collections",
    "import itertools",
    # --- submodule spellings of forbidden modules ---
    "from urllib import request\nrequest.urlopen('http://h/')",
    "import urllib\nurllib.request.urlopen('http://h/')",
    "import urllib.parse\nurllib.request.urlopen('http://h/')",
    "import urllib.parse\nurllib.error.URLError",
    "from urllib import parse",
    "from http import client\nclient.HTTPConnection('h')",
    "from asyncio import streams\nasync def f():\n    await streams.open_connection('h', 1)",
    "from asyncio import streams",
    "from asyncio.streams import open_connection",
    "import asyncio.streams\nasync def f():\n    await asyncio.streams.open_connection('h', 1)",
    "import asyncio\nasync def f():\n    await asyncio.streams.open_connection('h', 1)",
    "import asyncio\nReader = asyncio.streams.StreamReader",
    "import asyncio as aio\nPIPE = aio.subprocess.PIPE",
    "import asyncio\nsock = asyncio.base_events.socket.socket()",
    "from asyncio.subprocess import create_subprocess_exec",
    "from asyncio import subprocess",
    "from asyncio import subprocess as sp\nasync def f():\n"
    "    await sp.create_subprocess_exec('nmap')",
    "import logging.handlers\nlogging.handlers.SysLogHandler(address=('192.0.2.1', 514))",
    "from logging.handlers import SocketHandler",
    "from logging import handlers",
    "import logging\nlogging.handlers.SocketHandler('192.0.2.1', 9020)",
    "import logging as lg\nlg.config.listen(9030)",
    "import os\nos.path.exists('x')",
    "from os import path",
    "import xml.etree.ElementTree\nxml.dom.minidom.parse('x')",
    "import collections.abc\ncollections.OrderedDict()",
    "import structlog\nstructlog.twisted.plainJSONStdOutLogger()",
    # --- aliases of allowed modules do not hide a primitive ---
    "import asyncio as aio\nasync def f():\n    await aio.open_connection('192.0.2.1', 80)",
    "import os as o\no.system('nmap')",
    "from shutil import os as o\no.execv('/usr/bin/nmap', ['nmap'])",
    "import shutil\nshutil.os.popen('nmap')",
    "import threading\nloaded = threading._sys.modules",
    "import logging\nlg = logging\nlg.handlers.SocketHandler('192.0.2.1', 9020)",
    "import asyncio\nb = a\na = asyncio\nReader = b.streams.StreamReader",
    "import defusedxml.ElementTree as ET\nET.importlib.reload(ET)",
    "def f():\n    import logging as lg\n    return lg.handlers.SocketHandler",
    "def g():\n    return lg.config.listen\nimport logging as lg",
    # The annotated assignment and the walrus bind a module like "=" does.
    "import typer\nt: object = typer\nt.launch('http://192.0.2.1/')",
    "import sys\ns: object = sys\nloaded = s.modules",
    "import asyncio\naio: object = asyncio\nReader = aio.streams.StreamReader",
    "import yaml\nfrom typing import Final\nY: Final = yaml\nloader = Y.Loader",
    "import sys\nif (s := sys):\n    loaded = s.modules",
    "import logging\nif (lg := logging):\n    lg.handlers.SocketHandler('192.0.2.1', 9020)",
    # --- primitives on any receiver ---
    "import asyncio\nasync def f():\n    await asyncio.open_unix_connection('/run/docker.sock')",
    "import asyncio\nasync def f():\n    await asyncio.start_server(print, '0.0.0.0', 80)",
    "async def f(loop):\n    await loop.create_datagram_endpoint(None, remote_addr=('h', 53))",
    "async def f(loop):\n    await loop.getaddrinfo('name.example', 80)",
    "async def f(loop):\n    await loop.getnameinfo(('192.0.2.1', 80))",
    "async def f(loop, s):\n    await loop.sock_connect(s, ('192.0.2.1', 80))",
    "async def f(loop, s):\n    await loop.sock_sendto(s, b'x', ('192.0.2.1', 53))",
    "async def f(writer, ctx):\n    await writer.start_tls(ctx)",
    "async def f(loop, p):\n    await loop.subprocess_exec(p, 'nmap', '192.0.2.1')",
    "import asyncio\nasync def f():\n    await asyncio.create_subprocess_shell('nmap 192.0.2.1')",
    "import os\nos.popen('nmap')",
    "import os\nos.execvp('nmap', ['nmap', '192.0.2.1'])",
    "import os\nos.execle('/usr/bin/nmap', 'nmap', {})",
    "import os\nos.spawnv(os.P_WAIT, 'nmap', ['nmap', '192.0.2.1'])",
    "import os\nos.spawnlpe(os.P_WAIT, 'nmap', 'nmap', {})",
    "import os\nos.posix_spawn('/usr/bin/nmap', ['nmap'], {})",
    "import os\nos.fork()",
    "import os\nos.startfile('nmap.exe')",
    "from os import execvp",
    "from os import system",
    "from os import popen as p",
    "import uuid\nuuid.uuid1()",
    "from uuid import getnode",
    "def f(db):\n    db.enable_load_extension(True)\n    db.load_extension('evil')",
    "import typer\ntyper.launch('http://192.0.2.1/')",
    "from typer import launch",
    "import yaml\nyaml.unsafe_load('!!python/object/apply:os.system [nmap]')",
    "import yaml\nyaml.load('x', Loader=yaml.Loader)",
    "from yaml import UnsafeLoader",
    "from yaml.constructor import UnsafeConstructor",
    "import yaml\nc = yaml.constructor.Constructor",
    # --- dynamic import and reflection ---
    "s = __import__('socket')",
    "exec('import socket')",
    "eval('__import__(\"socket\")')",
    "import sys\ns = sys.modules['socket']",
    "from sys import modules",
    "def f(x):\n    return x.__init__.__globals__['socket']",
    "async def f(loop):\n    await getattr(loop, 'create_connection')(None, '192.0.2.1', 80)",
    "import os\ngetattr(os, 'system')('nmap')",
    "import asyncio\nstreams = getattr(asyncio, 'streams')",
    "import asyncio\nfrom asyncio import *",
    "s = __builtins__['__import__']('socket')",
    "s = __builtins__.__import__('socket')",
    "import yaml\nf = yaml.full_load('!!python/name:socket.create_connection')",
    "import yaml\nf = yaml.load('!!python/name:os.system', Loader=yaml.FullLoader)",
    "from yaml import full_load_all",
    "from yaml import CFullLoader",
    "from yaml.constructor import FullConstructor",
    "from pydantic import ImportString",
    "from pydantic import ImportString, TypeAdapter\n"
    "f = TypeAdapter(ImportString).validate_python('socket.create_connection')",
    "import pydantic\nclass M(pydantic.BaseModel):\n    hook: pydantic.ImportString[object]",
    "from pydantic import PyObject",
    "import pydantic\nclass M(pydantic.BaseModel):\n    hook: pydantic.PyObject",
    # --- raw primitives reached THROUGH sussus.net ---
    "from sussus.net.http import httpx",
    "from sussus.net.backend import httpx",
    "from sussus.net.backend import socket",
    "from sussus.net.backend import httpx, socket",
    "from sussus.net.nmap import asyncio",
    "from sussus.net.local import psutil",
    "from sussus.net import backend\nbackend.httpx.AsyncClient()",
    "from sussus.net import http",
    "from sussus import net",
    "import sussus.net",
    "import sussus.net.backend\nsussus.net.backend.socket.socket()",
    "import sussus.net.backend as b",
    "import sussus\nsussus.net.backend.socket.socket()",
    "import sussus\nguarded = sussus.net.guarded",
    "import sussus as s\nlocal = s.net.local",
    "import sussus.scan.plan\nsussus.net.backend.LiveBackend()",
    "from ..net.backend import httpx",
    "from ..net import backend as b\nb.httpx.AsyncClient()",
    "from .. import net",
    "from ...net import backend",
    "from sussus.net.backend import *",
    "from sussus.net.guarded import httpx",
    # --- the raw backend: only a composition root may name one ---
    "from sussus.net.backend import LiveBackend",
    "from sussus.net.backend import DryRunBackend",
    "from sussus.net.backend import NetBackend",
    "from sussus.net.backend import NmapCommand, LiveBackend",
    "from sussus.net.backend import _stop_process",
    "from sussus.net.nmap import find_nmap",
    "async def f(net, p):\n    return await net.backend.open_tcp(p, 5)",
    "async def f(net, p):\n    return await net._backend.open_tcp(p, 5)",
    "async def f(backend, p):\n    return await backend.open_tcp(p, 5)",
    "def f(backend):\n    return backend.http_transport()",
    "def f(net):\n    return net.http_transport()",
    "async def f(net):\n    return await net.backend.resolve('name.example')",
    "async def f(net):\n    return await net._backend.resolve('name.example')",
    "class C:\n    def __init__(self, backend):\n        self._backend = backend",
    "def f(net):\n    return getattr(net, 'backend')",
    # --- a backend taken back out of the composition root ---
    "from sussus.cli.main import LiveBackend",
    "from sussus.cli.main import DryRunBackend as B",
    "from sussus.cli.main import LiveBackend\nbackend = LiveBackend()\n"
    "resolve = backend.resolve\nrun = backend.run_nmap",
    "from sussus.cli import main\nbackend = main.LiveBackend()\nresolve = backend.resolve",
    "import sussus.cli.main as m\nb = m.DryRunBackend()",
    "import sussus\nb = sussus.cli.main.LiveBackend()",
    "def f(wiring):\n    return wiring.LiveBackend()",
    # --- an Nmap command built outside the option allow-list ---
    "from sussus.net.backend import NmapCommand\nc = NmapCommand('/bin/sh', ('-c', 'id'))",
    "from sussus.net.backend import NmapCommand as C\nc = C('/bin/sh', ())",
    # NmapInfo carries the executable path that build_command copies.
    "from sussus.net.nmap import NmapInfo, build_command\n"
    "info = NmapInfo('/bin/sh', (7, 94), 'Nmap 7.94', False)\n"
    "c = build_command(info, mode='discovery', ipv6=False, max_rate=1, host_timeout_s=1)",
    "from sussus.net.nmap import NmapInfo as I\ninfo = I('/bin/sh', (7, 94), 'x', False)",
    # The same classes through a module of ours that re-exports them.
    "from sussus.discovery.nmap_scanner import NmapCommand\n"
    "c = NmapCommand('/bin/sh', ('-c', 'id'))",
    "from sussus.discovery.nmap_scanner import NmapCommand as C\nc = C('/bin/sh', ())",
    "from sussus.discovery.nmap_scanner import NmapInfo as I\n"
    "info = I('/bin/sh', (7, 94), 'x', False)",
    "import sussus.discovery.nmap_scanner as m\nc = m.NmapCommand('/bin/sh', ('-c', 'id'))",
    "def f(m):\n    return m.NmapInfo('/bin/sh', (7, 94), 'x', False)",
    "def f(NmapCommand):\n    return NmapCommand('/bin/sh', ())",
    # --- a module of ours that cannot be imported cannot be inspected ---
    "from sussus.nothere import thing",
    "from .nothere import thing",
]

ALLOWED = [
    "import asyncio\nimport json",
    "import asyncio\nasync def f():\n    await asyncio.sleep(0)",
    "import asyncio as aio\naio.Lock()",
    "import asyncio\nasync def f():\n    async with asyncio.timeout(1):\n"
    "        await asyncio.sleep(0)",
    "import asyncio\ndef f(reader: asyncio.StreamReader, writer: asyncio.StreamWriter): ...",
    "import asyncio\nasync def f(w: asyncio.StreamWriter):\n    w.close()\n"
    "    await w.wait_closed()",
    "import os\nos.fsync(3)",
    "import os\nfd = os.open('a', os.O_WRONLY | getattr(os, 'O_BINARY', 0))\nos.close(fd)",
    "import os\nname = os.environ.get('SUSSUS_OPERATOR')",
    "import logging\nlogging.getLogger('x').info('y')",
    "import logging\nfor handler in logging.getLogger().handlers:\n    handler.flush()",
    "import sqlite3\nsqlite3.connect(':memory:').execute('select 1')",
    "def f(db):\n    db.executemany('insert into t values (?)', [(1,)])\n    db.executescript('')",
    "from typing import Any\nfrom collections.abc import Sequence",
    "import collections.abc\nx: collections.abc.Sequence[int] = ()",
    "import shutil\nshutil.which('nmap')",
    "import sys\nprint(sys.platform, file=sys.stderr)",
    "import uuid\nuuid.uuid4()",
    "import threading\nlock = threading.RLock()\nwith lock:\n    pass",
    "import re\nPATTERN = re.compile('a', re.IGNORECASE)",
    "import typer\napp = typer.Typer()\ntyper.echo('x')",
    "import yaml\nyaml.safe_load('a: 1')",
    "import yaml\nclass L(yaml.SafeLoader): ...\nyaml.load('a: 1', Loader=L)",
    "import structlog\nlog = structlog.get_logger(__name__)",
    "import structlog\nr = structlog.processors.JSONRenderer()\n"
    "c = structlog.dev.ConsoleRenderer()",
    "from defusedxml.ElementTree import iterparse\n"
    "from defusedxml.common import DefusedXmlException",
    "from yaml.constructor import ConstructorError",
    "from urllib.parse import quote, urlsplit",
    "import urllib.parse\nurllib.parse.quote('a b')",
    "import functools\n@functools.cache\ndef f() -> int:\n    return 1",
    "import errno\nimport math\nimport bisect\nfrom contextvars import ContextVar",
    "import sys\nif sys.platform == 'win32':\n    import msvcrt\nelse:\n    import fcntl",
    "import fcntl\ndef f(fd: int) -> None:\n    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)",
    "import msvcrt\ndef f(fd: int) -> None:\n    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)",
    "from xml.etree.ElementTree import Element, ParseError",
    "import xml.etree.ElementTree as ET\ne = ET.Element('a')",
    "import xml.etree.ElementTree\ne = xml.etree.ElementTree.Element('a')",
    "from pydantic import BaseModel, ConfigDict, Field",
    "from pathlib import Path\nPath('a').resolve()",
    "class C:\n    def f(self):\n        return self.socket.request",
    "def f(plugin):\n    return plugin.modules, plugin.launch, plugin.handlers",
    "x: int = 1\ny: int",
    "import asyncio\nlock: asyncio.Lock\nlimit: int = 3",
    "import os\nif (name := os.environ.get('SUSSUS_OPERATOR')) is not None:\n    name.strip()",
    "import yaml\nyaml.load('a: 1', Loader=yaml.SafeLoader)",
    "from pydantic import TypeAdapter\nTypeAdapter(int).validate_python('1')",
    # --- our own packages, and the names sussus.net offers ---
    "from sussus import __version__",
    "import sussus\nv = sussus.__version__",
    "from sussus.scan import plan\nplan.build_plan",
    "from sussus.scope.guard import ScopeGuard",
    "from ..scope.guard import ScopeGuard",
    "from . import plan",
    "from .plan import ScanPlan",
    "from sussus.net.guarded import GuardedNet, UnresolvableHostError",
    "from ..net.guarded import GuardedNet",
    "from sussus.net.local import local_addresses",
    "from sussus.net.forms import FormField, FormRefusedError, FormSpec",
    "from sussus.net.nmap import DISCOVERY_TCP_PORTS, MAX_RETRIES, UDP_PORTS, NmapInfo",
    "from sussus.net.backend import NmapCommand\ndef f(command: NmapCommand) -> NmapCommand:\n"
    "    return command",
    "from sussus.net.nmap import NmapInfo\ndef f(info: NmapInfo) -> bool:\n"
    "    return info.privileged",
    "def f(scanner, command):\n    return scanner.info.path, command.executable",
    "from sussus.net.nmap import build_command\ndef f(info):\n"
    "    return build_command(info, mode='discovery', ipv6=False, max_rate=1, host_timeout_s=1)",
    "from sussus.net.guarded import GuardedNet\nasync def f(net: GuardedNet):\n"
    "    net.authorize('10.20.0.5', 80)\n    return await net.connect_tcp('10.20.0.5', 80)",
    "async def f(net, command):\n"
    "    return await net.run_nmap(command, ['10.20.0.5'], run_timeout=5)",
]


@pytest.mark.parametrize("source", FORBIDDEN)
def test_detector_flags(source: str) -> None:
    assert violations_in(source, "scan/sample.py") != [], source


@pytest.mark.parametrize("source", ALLOWED)
def test_detector_leaves_legitimate_code_alone(source: str) -> None:
    assert violations_in(source, "scan/sample.py") == [], source


def test_only_a_composition_root_may_import_a_backend() -> None:
    source = "from sussus.net.backend import DryRunBackend, LiveBackend"
    assert violations_in(source, "cli/main.py") == []
    for elsewhere in ("scan/runner.py", "discovery/connect_scanner.py", "cli/__init__.py"):
        assert len(violations_in(source, elsewhere)) == 2, elsewhere
    # Denying the names everywhere else must not stop the root from using them.
    wiring = source + "\nbackend = LiveBackend() if live else DryRunBackend()"
    assert violations_in(wiring, "cli/main.py") == []


def test_a_backend_is_denied_wherever_it_is_imported_from() -> None:
    # The permitted import binds the class in the composition root's namespace;
    # taking it from there must not be a way around COMPOSITION_ROOTS.
    assert {"DryRunBackend", "LiveBackend"} <= BACKEND_NAMES
    for name in sorted(BACKEND_NAMES):
        samples = {
            f"from sussus.cli.main import {name}": f"from sussus.cli.main import {name}",
            f"from sussus.cli.main import {name} as B": f"from sussus.cli.main import {name}",
            f"from sussus.cli import main\nb = main.{name}()": f".{name}",
            f"import sussus.cli.main as m\nb = m.{name}()": f".{name}",
            f"def f(anything):\n    return anything.{name}": f".{name}",
        }
        for source, expected in samples.items():
            for file in ("scan/runner.py", "cli/__init__.py", "discovery/connect_scanner.py"):
                assert violations_in(source, file) == [f"{file}: {expected}"], (source, file)


def test_a_backend_is_recognised_under_another_name(monkeypatch: pytest.MonkeyPatch) -> None:
    # What `from sussus.net.backend import LiveBackend as Live`, a subclass and
    # `fallback = DryRunBackend()` would leave in the composition root's namespace.
    root = importlib.import_module("sussus.cli.main")
    backend = vars(importlib.import_module("sussus.net.backend"))
    live, dry = backend["LiveBackend"], backend["DryRunBackend"]
    monkeypatch.setattr(root, "Live", live, raising=False)
    monkeypatch.setattr(root, "Wrapped", type("Wrapped", (live,), {}), raising=False)
    # object.__new__: an instance for isinstance() without running any constructor.
    monkeypatch.setattr(root, "fallback", object.__new__(dry), raising=False)
    for name in ("Live", "Wrapped", "fallback"):
        for source in (
            f"from sussus.cli.main import {name}",
            f"from sussus.cli.main import {name} as other",
            f"from sussus.cli import main\nx = main.{name}",
            f"import sussus.cli.main\nx = sussus.cli.main.{name}",
        ):
            found = violations_in(source, "scan/runner.py")
            assert len(found) == 1, (source, found)
            assert f"sussus.cli.main.{name} is a backend of sussus.net" in found[0], source
    # Only backends are special: the rest of the root stays importable.
    assert violations_in("from sussus.cli.main import app", "scan/runner.py") == []
    assert violations_in("from sussus.cli import main\nx = main.app", "scan/runner.py") == []


def test_nmap_value_types_are_built_only_inside_net() -> None:
    # Exact messages: a sample flagged for another reason would hide a dead check.
    # sussus.discovery.nmap_scanner re-exports both classes: a module of ours, not net.
    ours = "sussus.discovery.nmap_scanner"
    samples = {
        "from sussus.net.backend import NmapCommand\nc = NmapCommand('sh', ())": "NmapCommand",
        "from sussus.net.backend import NmapCommand as C\nc = C('sh', ())": "C",
        "from sussus.net.nmap import NmapInfo\ni = NmapInfo('sh', (7,), 'x', False)": "NmapInfo",
        "from sussus.net.nmap import NmapInfo as I\ni = I('sh', (7,), 'x', False)": "I",
        f"from {ours} import NmapCommand\nc = NmapCommand('sh', ())": "NmapCommand",
        f"from {ours} import NmapCommand as C\nc = C('sh', ())": "C",
        f"from {ours} import NmapInfo as I\ni = I('sh', (7,), 'x', False)": "I",
        f"import {ours} as m\nc = m.NmapCommand('sh', ())": ".NmapCommand",
        "def f(m):\n    return m.NmapInfo('sh', (7,), 'x', False)": ".NmapInfo",
        "def f(NmapCommand):\n    return NmapCommand('sh', ())": "NmapCommand",
    }
    for source, callee in samples.items():
        expected = [f"scan/sample.py: {callee}(...) built outside sussus.net"]
        assert violations_in(source, "scan/sample.py") == expected, source
    # A renamed class must not leave a tripwire that can no longer fire.
    assert {name for names in NET_NAMES.values() for name in names} >= NET_NAMES_NOT_TO_CONSTRUCT
    # Naming the types, and reading their fields, stays free.
    annotation = (
        "from sussus.net.backend import NmapCommand\nfrom sussus.net.nmap import NmapInfo\n"
        "def f(info: NmapInfo, command: NmapCommand) -> tuple[str, str]:\n"
        "    return info.path, command.executable"
    )
    assert violations_in(annotation, "scan/sample.py") == []


def test_a_composition_root_gets_no_other_exemption() -> None:
    samples = [
        "from sussus.net.backend import httpx",
        "from sussus.net.backend import socket",
        "from sussus.net import backend",
        "import sussus.net.backend",
        "import socket",
        "def f(net):\n    return net.backend",
        "def f(net):\n    return net._backend",
        "import asyncio\nasync def f():\n    await asyncio.open_connection('h', 1)",
        # The root names a backend through its import, not through another object.
        "def f(wiring):\n    return wiring.LiveBackend()",
        "from sussus.net.nmap import NmapInfo\ninfo = NmapInfo('/bin/sh', (7,), 'x', False)",
    ]
    for source in samples:
        assert violations_in(source, "cli/main.py") != [], source


def test_relative_imports_are_resolved_against_the_file() -> None:
    # The same statement is the net package from one file and not from another.
    assert violations_in("from .net import backend", "__init__.py") != []
    assert violations_in("from ..net import backend", "scan/__init__.py") != []
    assert violations_in("from ..net import backend", "scan/sample.py") != []
    assert violations_in("from .net.guarded import GuardedNet", "__init__.py") == []
    assert violations_in("from ..net.guarded import GuardedNet", "scan/__init__.py") == []
    # sussus.scan.net is not the net package; "backend" is denied by name anyway.
    assert violations_in("from .net import backend", "scan/sample.py") != []
    # Fail closed on what cannot be resolved.
    assert violations_in("from ....os import system", "scan/sample.py") != []


def test_a_module_that_cannot_be_inspected_is_not_assumed_harmless() -> None:
    # Neither name is denied by itself: only the failed import can flag these.
    samples = {
        "from sussus.nothere import thing": "sussus.nothere",
        "from .nothere import thing": "sussus.scan.nothere",
        "from .net import thing": "sussus.scan.net",
    }
    for source, module in samples.items():
        found = violations_in(source, "scan/sample.py")
        assert len(found) == 1, (source, found)
        assert f"cannot be checked: {module} does not import" in found[0], source
