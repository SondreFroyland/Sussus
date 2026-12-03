"""Sussus's --disable-features must repeat Playwright's own list.

Chromium obeys only the last ``--disable-features`` switch, and Sussus's comes
after Playwright's. A Playwright upgrade that disables one more feature then
fails here, instead of Chromium silently turning that feature back on.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest

from sussus.net.browser import FLAGS, OWN_DISABLED_FEATURES, PLAYWRIGHT_DISABLED_FEATURES


def _playwright_list() -> list[str]:
    spec = importlib.util.find_spec("playwright")
    if spec is None or spec.origin is None:
        pytest.skip("playwright is not installed")
    bundle = Path(spec.origin).parent / "driver/package/lib/coreBundle.js"
    if not bundle.is_file():
        pytest.skip("this Playwright has no coreBundle.js")
    text = bundle.read_text("utf-8")
    m = re.search(r"disabledFeatures = \[(.*?)\n\s*\]", text, re.DOTALL)
    assert m is not None, "Playwright's disabledFeatures list not found: check the bundle"
    body = re.sub(r"//[^\n]*", "", m.group(1))
    return re.findall(r'"([^"]+)"', body)


def test_our_switch_holds_playwrights_list_and_ours() -> None:
    (switch,) = [f for f in FLAGS if f.startswith("--disable-features=")]
    features = switch.removeprefix("--disable-features=").split(",")
    assert set(OWN_DISABLED_FEATURES) <= set(features)
    assert set(PLAYWRIGHT_DISABLED_FEATURES) <= set(features)


def test_playwrights_list_is_the_one_we_repeat() -> None:
    found = _playwright_list()
    assert "HttpsUpgrades" in found, found  # the list was read, not an empty match
    missing = set(found) - set(PLAYWRIGHT_DISABLED_FEATURES)
    assert not missing, f"add to PLAYWRIGHT_DISABLED_FEATURES: {sorted(missing)}"
