"""Unit tests for scripts/pypi_onboard.py."""

from __future__ import annotations

import io
import json
import subprocess
import urllib.error
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from scripts import pypi_onboard


class _FakeResponse:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._body = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def test_get_package_version(tmp_path: Path) -> None:
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text('[project]\nname = "ledgercomb"\nversion = "0.1.0"\n', encoding="utf-8")
    assert pypi_onboard.get_package_version(pyproject) == "0.1.0"

    missing = tmp_path / "missing.toml"
    missing.write_text('[project]\nname = "ledgercomb"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="Missing"):
        pypi_onboard.get_package_version(missing)


def test_should_release_version() -> None:
    assert pypi_onboard.should_release_version("0.0.1", set()) is False
    assert pypi_onboard.should_release_version("0.1.0", set()) is True
    assert pypi_onboard.should_release_version("0.1.0", {"v0.1.0"}) is False
    assert pypi_onboard.should_release_version("0.2.0", {"v0.1.0"}) is True


def test_check_pypi_status() -> None:
    with patch(
        "urllib.request.urlopen",
        return_value=_FakeResponse({"info": {"version": "0.1.0"}}),
    ):
        status, detail = pypi_onboard.check_pypi_status("ledgercomb")
    assert status == "TAKEN"
    assert "0.1.0" in detail

    err_404 = urllib.error.HTTPError(
        url="https://pypi.org/pypi/ledgercomb/json",
        code=404,
        msg="Not Found",
        hdrs=None,  # type: ignore[arg-type]
        fp=io.BytesIO(b""),
    )
    with patch("urllib.request.urlopen", side_effect=err_404):
        status, _ = pypi_onboard.check_pypi_status("ledgercomb")
    assert status == "AVAILABLE"

    err_503 = urllib.error.HTTPError(
        url="https://pypi.org/pypi/ledgercomb/json",
        code=503,
        msg="Service Unavailable",
        hdrs=None,  # type: ignore[arg-type]
        fp=io.BytesIO(b""),
    )
    with patch("urllib.request.urlopen", side_effect=err_503):
        status, detail = pypi_onboard.check_pypi_status("ledgercomb")
    assert status == "UNKNOWN"
    assert "503" in detail

    with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("offline")):
        status, detail = pypi_onboard.check_pypi_status("ledgercomb")
    assert status == "ERROR"
    assert "offline" in detail

    with patch.object(pypi_onboard, "PYPI_API_URL", "https://example.invalid/{name}"):
        with pytest.raises(ValueError, match="Refusing non-PyPI URL"):
            pypi_onboard.check_pypi_status("ledgercomb")


def test_check_build_tools() -> None:
    with patch(
        "importlib.util.find_spec",
        side_effect=lambda mod: object() if mod == "build" else None,
    ):
        assert pypi_onboard.check_build_tools() == ["twine"]


def test_build_and_verify_package(tmp_path: Path) -> None:
    ok_proc = subprocess.CompletedProcess(args=[], returncode=0, stdout="ok\n", stderr="")
    fail_proc = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="boom")

    with patch("subprocess.run", return_value=ok_proc):
        assert pypi_onboard.build_package(tmp_path) == (True, "ok\n")
    with patch("subprocess.run", return_value=fail_proc):
        assert pypi_onboard.build_package(tmp_path) == (False, "boom")

    with patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="build", timeout=120)):
        ok, msg = pypi_onboard.build_package(tmp_path)
    assert ok is False
    assert "timed out" in msg

    dist = tmp_path / "dist"
    dist.mkdir()
    ok, msg = pypi_onboard.verify_package(dist)
    assert ok is False
    assert "no artifacts" in msg

    (dist / "ledgercomb-0.1.0-py3-none-any.whl").write_bytes(b"wheel")
    with patch("subprocess.run", return_value=ok_proc):
        assert pypi_onboard.verify_package(dist) == (True, "ok")
    with patch("subprocess.run", return_value=fail_proc):
        assert pypi_onboard.verify_package(dist) == (False, "boom")
    with patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="twine", timeout=60)):
        ok, msg = pypi_onboard.verify_package(dist)
    assert ok is False
    assert "timed out" in msg


def test_main_modes(capsys: pytest.CaptureFixture[str]) -> None:
    assert pypi_onboard.main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == "0.1.0"

    assert pypi_onboard.main([]) == 0
    out = capsys.readouterr().out
    assert "Package: ledgercomb" in out
    assert "https://pypi.org/manage/project/ledgercomb/settings/publishing/" in out

    with pytest.raises(SystemExit) as exc:
        pypi_onboard.main(["--check-pypi"])
    assert exc.value.code == 2

    with (
        patch("scripts.pypi_onboard.check_build_tools", return_value=[]),
        patch("scripts.pypi_onboard.check_pypi_status", return_value=("AVAILABLE", "available")),
    ):
        assert pypi_onboard.main(["--dry-run", "--check-pypi"]) == 0
    out = capsys.readouterr().out
    assert "Build tools: ok" in out
    assert "PyPI status: AVAILABLE" in out

    with patch("scripts.pypi_onboard.check_build_tools", return_value=["twine"]):
        assert pypi_onboard.main(["--dry-run"]) == 1
    assert "Missing build tools: twine" in capsys.readouterr().err

    with (
        patch("shutil.rmtree"),
        patch("scripts.pypi_onboard.build_package", return_value=(True, "built")),
        patch("scripts.pypi_onboard.verify_package", return_value=(True, "PASSED")),
    ):
        assert pypi_onboard.main(["--build"]) == 0
    assert "PASSED" in capsys.readouterr().out

    with (
        patch("shutil.rmtree"),
        patch("scripts.pypi_onboard.build_package", return_value=(False, "bad build")),
    ):
        assert pypi_onboard.main(["--build"]) == 1
    assert "bad build" in capsys.readouterr().err

    with (
        patch("shutil.rmtree"),
        patch("scripts.pypi_onboard.build_package", return_value=(True, "built")),
        patch("scripts.pypi_onboard.verify_package", return_value=(False, "bad wheel")),
    ):
        assert pypi_onboard.main(["--build"]) == 1
    assert "bad wheel" in capsys.readouterr().err
