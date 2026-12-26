"""Tests for PEP 639 pyproject.toml metadata."""

from __future__ import annotations

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PYPROJECT_PATH = ROOT / "pyproject.toml"


def test_pyproject_metadata_and_urls() -> None:
    data = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
    project = data["project"]
    assert project["name"] == "ledgercomb"
    assert project["version"] == "0.0.1"
    assert project["license"] == "MIT"
    assert project["requires-python"] == ">=3.12"
    assert project["dependencies"] == ["pyyaml>=6.0"]
    assert "License :: OSI Approved :: MIT License" not in project["classifiers"]

    opt = project["optional-dependencies"]
    for extra in ("beancount", "plaid", "test", "build", "dev"):
        assert extra in opt

    urls = project["urls"]
    assert urls["Homepage"] == "https://ledgercomb.combsmith.com"
    assert urls["Commercial Support"] == "https://combsmith.com"
    assert urls["Repository"] == "https://github.com/combsmith/ledgercomb.git"
