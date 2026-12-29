"""The number that says whether two comparisons were made by the same code."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

import sussus
from sussus.matching.stored import fingerprint


def test_every_file_that_compares_counts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """One that was left out would make a corrected rule look like news from the data."""
    root = tmp_path / "sussus"
    package = Path(sussus.__file__).parent
    shutil.copytree(package, root, ignore=shutil.ignore_patterns("__pycache__"))
    monkeypatch.setattr(sussus, "__file__", str(root / "__init__.py"))
    compute = fingerprint.__wrapped__
    before = compute()
    files = [*root.glob("matching/**/*.py"), *root.glob("vulndb/**/*.py")]
    assert any(path.parent.name == "microsoft" for path in files)
    for path in files:
        text = path.read_bytes()
        path.write_bytes(text + b"\n# corrected\n")
        assert compute() != before, path
        path.write_bytes(text)
    assert compute() == before
    (root / "cli" / "main.py").write_text("# another way to print\n", encoding="utf-8")
    assert compute() == before
