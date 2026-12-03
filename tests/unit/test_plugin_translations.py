"""Every built-in check carries Norwegian (bokmål) report text."""

from __future__ import annotations

import re

from sussus.plugins.api import Plugin
from sussus.plugins.loader import BUILTIN_DIR, load_dir


def _plugins() -> list[Plugin]:
    return load_dir(BUILTIN_DIR, trusted=True)


def test_every_builtin_plugin_is_loaded() -> None:
    files = [
        p
        for p in BUILTIN_DIR.iterdir()
        if p.suffix in (".py", ".yaml", ".yml") and not p.name.startswith(("_", "."))
    ]
    assert len(_plugins()) == len(files)


def test_every_builtin_plugin_has_nb_text() -> None:
    missing = [p.meta.id for p in _plugins() if "nb" not in p.meta.translations]
    assert missing == []


def test_nb_names_are_unique() -> None:
    names = [p.meta.translations["nb"].name for p in _plugins()]
    assert len(set(names)) == len(names)


def test_nb_text_is_not_the_english_text() -> None:
    same = []
    for plugin in _plugins():
        meta, nb = plugin.meta, plugin.meta.translations["nb"]
        for field in ("name", "description", "remediation"):
            if getattr(nb, field) == getattr(meta, field):
                same.append(f"{meta.id}.{field}")
    assert same == []


# Wording the nb text must not use, with the term it uses instead. Keeps plugin text in
# line with the report catalogue (scope is "omfang") and with itself ("deprecated" is
# "avviklet", as in the Norwegian reading of RFC 8996 and RFC 9142).
_AVOID = {
    r"\bscope\b": "omfang",
    r"\bleaf\b": "sertifikat",
    r"\butdatert\b": "avviklet",
    r"\bforeldet\b": "avviklet",
    r"\bfantes allerede ikke\b": "var allerede fjernet",
}


def test_nb_text_avoids_inconsistent_terms() -> None:
    hits = []
    for plugin in _plugins():
        nb = plugin.meta.translations["nb"]
        for field in ("name", "description", "remediation"):
            text = getattr(nb, field)
            for pattern, instead in _AVOID.items():
                if re.search(pattern, text, re.IGNORECASE):
                    hits.append(f"{plugin.meta.id}.{field}: {pattern} (use {instead!r})")
    assert hits == []


def test_nb_text_repeats_no_phrase_in_one_sentence() -> None:
    # Caught once: "... før autentisering, noe som utvider angrepsflaten før autentisering".
    repeated = []
    for plugin in _plugins():
        nb = plugin.meta.translations["nb"]
        for sentence in re.split(r"[.;:]\s", nb.description):
            words = re.findall(r"[\w-]+", sentence.lower())
            pairs = [" ".join(words[i : i + 2]) for i in range(len(words) - 1)]
            dupes = {p for p in pairs if pairs.count(p) > 1 and len(p) > 12}
            if dupes:
                repeated.append(f"{plugin.meta.id}: {sorted(dupes)}")
    assert repeated == []


def test_yaml_plugin_text_is_read_as_utf8() -> None:
    (plugin,) = [p for p in _plugins() if p.meta.id == "http-security-headers"]
    nb = plugin.meta.translations["nb"]
    assert nb.name == "Manglende HTTP-sikkerhetsheadere"
    assert nb.description.startswith("Webserverens svar på en forespørsel etter / mangler")
