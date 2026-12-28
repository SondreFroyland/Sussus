"""Find, validate and load check plugins.

Built-in plugins live in ``sussus/plugins_builtin``; ``--plugin-dir`` adds
more. Every plugin is validated when it is loaded, and one invalid plugin
stops the scan before any traffic: a check that silently fails to load would
read as "nothing found".
"""

from __future__ import annotations

import hashlib
import importlib.util
import sys
from collections.abc import Container, Iterable
from pathlib import Path

import yaml
from pydantic import ValidationError

from sussus.plugins.api import Plugin
from sussus.plugins.programs import ProgramCheck, ProgramSpec
from sussus.plugins.safety import plugin_violations
from sussus.plugins.yaml_plugin import YamlPlugin, YamlSpec
from sussus.recognition.products import PRODUCTS

BUILTIN_DIR = Path(__file__).resolve().parent.parent / "plugins_builtin"
# The checks of one recognised program each (plugins/programs.py), a YAML file per check.
PROGRAMS_DIR = BUILTIN_DIR / "programs"
MAX_PLUGIN_BYTES = 256 * 1024


class PluginError(Exception):
    """A plugin file is invalid. The message names the file."""


def _yaml(path: Path, text: str) -> Plugin:
    try:
        data = yaml.safe_load(text)
        if isinstance(data, dict) and "program" in data:
            return ProgramCheck(ProgramSpec.model_validate(data))
        return YamlPlugin(YamlSpec.model_validate(data))
    except yaml.YAMLError as exc:
        raise PluginError(f"{path}: not valid YAML: {exc}") from None
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in e['loc']) or '<root>'}: {e['msg']}" for e in exc.errors()
        )
        raise PluginError(f"{path}: {problems}") from None


def _python(path: Path, text: str, *, trusted: bool, trust_code: bool = False) -> Plugin:
    if not trusted:
        problems = plugin_violations(text, str(path))
        if problems:
            raise PluginError(f"{path}: refused: {'; '.join(problems)}")
        if not trust_code:
            # The static check is a lint, not a sandbox: Python in this process
            # can reach a socket. The operator vouches for the code, by flag.
            raise PluginError(
                f"{path}: a Python plugin runs inside the scanner with its network access; "
                "read it, then pass --trust-plugin-code (its hash goes into the audit log)"
            )
    name = f"sussus_plugin_{path.stem.replace('-', '_')}_{abs(hash(path)) & 0xFFFFFF:x}"
    module = sys.modules.get(name)
    if module is None or getattr(module, "__file__", None) != str(path):
        # ponytail: a file loaded once is reused for the life of the process
        # (one module object per plugin); restart to pick up an edited plugin.
        spec = importlib.util.spec_from_file_location(name, path)
        if spec is None or spec.loader is None:
            raise PluginError(f"{path}: cannot be imported")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException as exc:
            del sys.modules[name]
            if isinstance(exc, ValidationError | ValueError):
                raise PluginError(f"{path}: invalid metadata: {exc}") from None
            raise
    plugin = getattr(module, "PLUGIN", None)
    if not isinstance(plugin, Plugin) or not hasattr(plugin, "meta"):
        raise PluginError(f"{path}: must define PLUGIN = <a Plugin instance with meta>")
    return plugin


def load_dir(
    directory: Path,
    *,
    trusted: bool = False,
    trust_code: bool = False,
    files: list[tuple[str, str]] | None = None,
) -> list[Plugin]:
    """Load every plugin file in ``directory``; ``files`` receives ``(path, sha256)``."""
    plugins: list[Plugin] = []
    for path in sorted(directory.iterdir()):
        if path.name.startswith(("_", ".")) or path.suffix not in (".yaml", ".yml", ".py"):
            continue
        if path.stat().st_size > MAX_PLUGIN_BYTES:
            raise PluginError(f"{path}: larger than {MAX_PLUGIN_BYTES} bytes")
        raw = path.read_bytes()
        text = raw.decode("utf-8")
        if files is not None:
            # ponytail: the hash is of the bytes checked here; the import reads
            # the file again. Someone who can rewrite the plugin directory in
            # between already controls what the operator runs.
            files.append((str(path), hashlib.sha256(raw).hexdigest()))
        if path.suffix == ".py":
            plugins.append(_python(path, text, trusted=trusted, trust_code=trust_code))
        else:
            plugins.append(_yaml(path, text))
    return plugins


def _program_problem(plugin: Plugin, ids: Container[str]) -> str:
    """Why a check of one web program would never run, or not as it says; "" when it would."""
    if not plugin.meta.program:
        return ""
    if not isinstance(plugin, ProgramCheck):
        return "only a check of the form in plugins/programs.py can name a program"
    if plugin.meta.program not in {product.name for product in PRODUCTS}:
        return f"program {plugin.meta.program!r} has no row in recognition/products.py"
    missing = [other for other in plugin.spec.unless if other not in ids]
    return f"unless names unknown checks: {', '.join(missing)}" if missing else ""


def load_plugins(
    extra_dirs: Iterable[Path] = (),
    *,
    trust_code: bool = False,
    files: list[tuple[str, str]] | None = None,
) -> list[Plugin]:
    """Built-in plugins plus those in ``extra_dirs``. Raises PluginError on any problem.

    Built-in Python plugins are covered by the architecture test of the
    package. Plugins from other directories pass :func:`plugin_violations`,
    and Python ones also need ``trust_code``. ``files`` receives the path and
    SHA-256 of every file loaded from ``extra_dirs``.
    """
    plugins = load_dir(BUILTIN_DIR, trusted=True) + load_dir(PROGRAMS_DIR, trusted=True)
    for directory in extra_dirs:
        if not directory.is_dir():
            raise PluginError(f"{directory}: not a directory")
        plugins += load_dir(directory, trust_code=trust_code, files=files)
    seen: dict[str, str] = {}
    for plugin in plugins:
        if plugin.meta.id in seen:
            raise PluginError(f"two plugins have the id {plugin.meta.id!r}")
        seen[plugin.meta.id] = plugin.meta.name
    for plugin in plugins:
        problem = _program_problem(plugin, seen)
        if problem:
            raise PluginError(f"plugin {plugin.meta.id!r}: {problem}")
    return sorted(plugins, key=lambda p: p.meta.id)
